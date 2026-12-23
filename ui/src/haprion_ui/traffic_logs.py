"""Bounded, read-only reading of the traffic the collector maintains.

The rows are the database's, and the freshness comes from the metadata files
beside the mirror.

Everything here treats the files as untrusted text. A node writes its own log,
and a node can be compromised; what it must never be able to do is decide how
much this process reads, how long a field is, or what a template renders.
"""

from __future__ import annotations

import builtins
import ipaddress
import json
import os
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from pathlib import Path
from typing import Any, Literal, cast

from haprion import file_state
from haprion.digits import is_digits
from haprion.generate import WAF_INTERRUPTED, WAF_OBSERVED, backend_name, frontend_vip
from haprion.proxy_model import NAME, Proxy, server_name, wildcard_expression, wildcard_matches
from psycopg import Connection, sql
from psycopg.rows import class_row

MAX_NODE_ID = 64
NODE_ID = re.compile(rf"^[A-Za-z0-9][A-Za-z0-9_.-]{{0,{MAX_NODE_ID - 1}}}$")
MAX_NODES = 64
MAX_META_BYTES = 4096
MAX_SEARCH_TOKENS = 64
MAX_SEARCH_DEPTH = 12
META_SUFFIX = ".meta.json"
POSITIONAL_SERVER = re.compile(r"^s[1-9][0-9]*$")


@dataclass(frozen=True, slots=True)
class Entry:
    cluster: str
    node: str
    at: datetime
    request: int
    client: str
    method: str
    host: str
    path: str
    frontend: str
    backend: str
    server: str
    status: int
    request_time: int
    queue_time: int
    connect_time: int
    response_time: int
    total_time: int
    bytes: int
    rule: str = ""
    """The access rule the request met, as `name:log` or `name:deny`; empty if none."""
    termination: str = ""
    """HAProxy's two letters for how the session ended (0106); `--` normally."""
    request_id: str = ""
    """The ID the frontend gave the request and sent to its backend as `X-Request-ID` (0123, B523)."""
    tls: str = ""
    """HAProxy's name for the client's TLS version, `TLSv1.3`; empty without TLS or in an older row (0123)."""
    http: str = ""
    """The client's HTTP version as HAProxy says it, `1.1`, `2.0` or `3.0`; empty in an older row (0123)."""
    event: builtins.bytes = b""
    """The row's own identity (its 32-byte `event_id`): the last tie-break in the order (0111)."""
    inserted_at: datetime | None = None
    """When the row reached the database (0117): after `at`, by minutes, or by hours from a node that was behind."""
    server_address: str | None = None
    """Where the request went, as HAProxy connected (0133, review 26-12-12 A1); None in a row from before."""
    proxy: str = ""
    """The stored object the request belongs to (B550), where that is certain; empty otherwise."""

    @property
    def ended(self) -> str:
        """How the session ended, in words; empty when it ended normally or is not known."""

        return ended_in_words(self.termination)

    @property
    def protocol(self) -> str:
        """How the client spoke, as a reader says it: `HTTP/2 · TLS 1.3`; empty in an older row."""

        return " · ".join(
            part for part in (http_in_words(self.http), tls_in_words(self.tls)) if part
        )

    @property
    def transfer_time(self) -> int:
        """HAProxy's Td: what *Total* holds beyond the steps before it, the response body on its way out.

        `Td = Ta - (TR + Tw + Tc + Tr)`, leaving out a step never reached
        (HAProxy's configuration manual, 8.4). Without the server's headers
        (Tr -1) no body was sent, so there is no transfer to show, only a wait.
        """

        steps = (self.request_time, self.queue_time, self.connect_time, self.response_time)
        if self.response_time < 0 or self.total_time < 0:
            return -1
        transfer = self.total_time - sum(step for step in steps if step >= 0)
        return transfer if transfer >= 0 else -1

    @property
    def timings(self) -> tuple[tuple[str, str], ...]:
        """HAProxy's times in the order a request goes through them, with `–` for a step never reached.

        *Transfer* stands before *Total*, so that the steps add up to it (26-11-17).
        """

        steps = [(label, getattr(self, field)) for label, field in TIMINGS]
        steps.insert(-1, ("Transfer", self.transfer_time))
        return tuple((label, shown_duration(value)) for label, value in steps)


#
# HAProxy's timers as the log format records them (generate.py,
# HTTP_TRAFFIC_LOG_FORMAT): %TR, %Tw, %Tc, %Tr and %Ta, in the order a request
# goes through them; *Transfer* (Td) is worked out from them, not logged. HAProxy writes -1 for a step the request never reached - a
# queue it did not wait in, a server it never connected to - and that is not
# zero, so it is shown as a dash rather than as "0 ms" (B496, 1).
#
TIMINGS = (
    ("Request received", "request_time"),
    ("Queue", "queue_time"),
    ("Connect", "connect_time"),
    ("Server response", "response_time"),
    ("Total", "total_time"),
)


def shown_duration(milliseconds: int) -> str:
    """Milliseconds as a reader takes them in: `4 ms`, `2.95 s`, `30.0 s`; `–` when not reached."""

    if milliseconds < 0:
        return "–"
    if milliseconds < 1000:
        return f"{milliseconds} ms"
    #
    # Two decimals below ten seconds, one above - and the turn where rounding
    # would otherwise write 9999 ms as "10.00 s".
    #
    if milliseconds < 9995:
        return f"{milliseconds / 1000:.2f} s"
    return f"{milliseconds / 1000:.1f} s"


#
# HAProxy's termination state (configuration.txt, "Session state at
# disconnection"): who ended the session, then where it was.
#
_ENDED_BY = {
    "C": "The client ended it",
    "S": "The server ended it",
    "P": "The proxy ended it",
    "L": "The proxy answered it itself",
    "R": "The proxy ran out of a resource",
    "I": "An internal error ended it",
    "D": "The server was marked down",
    "U": "A backup server took over",
    "K": "An administrator ended it",
    #
    # Lowercase: a side's timeout ran out (26-11-08). Left out until then, so
    # the endings a reader most needed told - `sH`, a server that never sent
    # its headers in time - said nothing at all.
    #
    "c": "The client's timeout ran out",
    "s": "The server's timeout ran out",
}
_ENDED_WHILE = {
    "R": " while the request came in",
    "Q": " while it waited in the queue",
    "C": " while connecting to the server",
    "H": " while waiting for the server's headers",
    "D": " while the data was sent",
    "L": " while the last data went out",
    "T": " while it was held back",
}


def http_in_words(version: str) -> str:
    """`2.0` as `HTTP/2`, `1.0` as `HTTP/1.0`: the names the protocols go by.

    Only 2 and 3 are named by their major number; HTTP/1.0 and HTTP/1.1 are two
    protocols, and a row must not show one as the other.
    """

    if not version:
        return ""
    return {"2.0": "HTTP/2", "3.0": "HTTP/3"}.get(version, f"HTTP/{version}")


def tls_in_words(version: str) -> str:
    """`TLSv1.3` as `TLS 1.3`; a name of another form as HAProxy wrote it."""

    return version.replace("TLSv", "TLS ", 1) if version.startswith("TLSv") else version


def ended_in_words(termination: str) -> str:
    if len(termination) != 2 or termination == "--":
        return ""
    who, where = termination[0], termination[1]
    said = _ENDED_BY.get(who)
    if said is None:
        return ""
    return said + _ENDED_WHILE.get(where, "")


#
# A connection that failed before it carried a request (B570, B575), as the
# collector stored it (`connection_error`, 0130). The reasons are HAProxy's
# own words, never reworded: `error` is its `fc_err_str`, and `tls_error` the
# TLS library's, of which the part after `::` is the reason itself
# (`error:0A0000C1:SSL routines::no shared cipher`). A request HAProxy could
# not read has no error of its own (`fc_err` 0, "Success") and is told by its
# status.
#
_TLS_VERSIONS = {
    "0304": "TLS 1.3",
    "0303": "TLS 1.2",
    "0302": "TLS 1.1",
    "0301": "TLS 1.0",
    "0300": "SSL 3.0",
}


@dataclass(frozen=True, slots=True)
class FailedConnection:
    cluster: str
    node: str
    at: datetime
    client: str
    client_port: int
    frontend: str
    address: str
    port: int
    name: str
    """The name the client asked for (SNI); empty when it sent none."""
    error: str
    error_code: int
    tls_error: str
    handshake_time: int
    """HAProxy's %Th in milliseconds; -1 where the handshake never completed."""
    status: int
    termination: str
    offered_versions: str
    """The versions the client's hello offered, as HAProxy writes them: four hex digits each."""
    offered_ciphers: str
    """The ciphers the client's hello offered, by name, comma-separated."""
    event: builtins.bytes = b""
    inserted_at: datetime | None = None

    @property
    def vip(self) -> str:
        """The VIP the client reached, from its generated frontend; the frontend's name otherwise."""

        return frontend_vip(self.frontend) or self.frontend

    @property
    def is_http(self) -> bool:
        """An HTTP request HAProxy could not read, rather than a connection that failed (B575)."""

        return self.error_code == 0 and self.status > 0

    @property
    def reason(self) -> str:
        """The TLS library's reason, without the codes before it; empty when it gave none."""

        return self.tls_error.rpartition("::")[2] if "::" in self.tls_error else self.tls_error

    @property
    def happened(self) -> str:
        """What happened, in HAProxy's words: `SSL handshake failure · no shared cipher`, `400 Bad Request`."""

        if self.is_http:
            try:
                return f"{self.status} {HTTPStatus(self.status).phrase}"
            except ValueError:
                return str(self.status)
        return " · ".join(part for part in (self.error, self.reason) if part)

    @property
    def handshake(self) -> str:
        """How long the handshake took, or that it never completed."""

        return "never completed" if self.handshake_time < 0 else shown_duration(self.handshake_time)

    @property
    def versions(self) -> tuple[str, ...]:
        """The versions offered, as a reader names them; a value nobody uses (GREASE) left out."""

        found = (
            self.offered_versions[at : at + 4].lower()
            for at in range(0, len(self.offered_versions), 4)
        )
        return tuple(_TLS_VERSIONS[value] for value in found if value in _TLS_VERSIONS)

    @property
    def ciphers(self) -> tuple[str, ...]:
        return tuple(cipher for cipher in self.offered_ciphers.split(",") if cipher)


LASTING_RUNS = 5
#
# The collector's JOINING_SECONDS: a node never reached and first tried less
# than this ago is one still being joined, not a fault (26-10-27, F25).
#
JOINING_SECONDS = 300


@dataclass(frozen=True, slots=True)
class Freshness:
    """When the manager last managed to talk to one node.

    This is the part that makes a silent node visible. Without it a node that
    stopped answering an hour ago looks exactly like a node nobody is calling,
    and the page would be most reassuring precisely when it should not be.
    """

    cluster: str
    node: str
    last_attempt: datetime | None
    last_success: datetime | None
    outcome: str
    current_complete: bool | None = None
    remaining_bytes: int | None = None
    pending_days: int | None = None
    #
    # Successful runs in a row that ended with today incomplete (26-10-12).
    # `None` from a collector older than the count.
    #
    behind_runs: int | None = None
    #
    # The collector's first try at this node; `None` from a collector older
    # than the field.
    #
    first_attempt: datetime | None = None
    #
    # Why a run was `budget`: `share` when this node's own parts are what fill
    # the manager's copy (the other nodes are fetched as usual), `volume` when
    # the filesystem is short of room for another reason (review 2026-11-05,
    # T02).
    #
    budget_reason: str | None = None
    #
    # How the WAF journal's last read ended, apart from the traffic log's
    # (review 2026-11-05, T03): `ok`, or what went wrong. `None` from a
    # collector older than the field.
    #
    waf_outcome: str | None = None
    waf_last_success: datetime | None = None
    #
    # True while the database is over its share of its volume with today's
    # partitions alone, and the collector keeps today's logs in its copy without
    # importing them (review 2026-11-05, T05).
    #
    import_paused: bool = False
    #
    # What the collector knows its copy or the database is missing, per day:
    # (day, records skipped, bytes removed before they were imported). Kept for
    # as long as the day is (review 2026-11-05, T06).
    #
    gaps: tuple[tuple[str, int, int], ...] = ()

    def with_recent_gaps(self, *, now: datetime) -> Freshness:
        """This node with the skipped records of the last `RECENT_GAP_DAYS` days only.

        The collector keeps a day's count for the 14 days of its window; an
        unreadable record or two is normal, and a warning for as long as the
        count is kept would not be believed (review 2026-11-05, U06). The bytes
        the budget removed before they were imported are a hole in the log for as
        long as the day is kept, and stay (Y05).
        """

        first = (now.astimezone(UTC).date() - timedelta(days=RECENT_GAP_DAYS - 1)).isoformat()
        gaps = tuple(
            (day, skipped if day >= first else 0, lost) for day, skipped, lost in self.gaps
        )
        return replace(self, gaps=tuple(gap for gap in gaps if gap[1] or gap[2]))

    def skipped_records(self) -> int:
        return sum(skipped for _day, skipped, _lost in self.gaps)

    def lost_days(self) -> tuple[str, ...]:
        return tuple(day for day, _skipped, lost in self.gaps if lost)

    def gap_days(self) -> tuple[str, ...]:
        return tuple(day for day, skipped, _lost in self.gaps if skipped)

    def waf_failed(self) -> bool:
        return self.waf_outcome is not None and self.waf_outcome != "ok"

    def waf_behind(self) -> bool:
        """The journal is read, and holds more than has been stored yet (review 26-12-23, R46)."""

        return self.waf_outcome == "behind"

    def waf_stale_seconds(self, *, now: datetime) -> float | None:
        if self.waf_last_success is None:
            return None
        return max(0.0, (now - self.waf_last_success).total_seconds())

    def being_joined(self, *, now: datetime) -> bool:
        return (
            self.last_success is None
            and self.outcome == "ssh"
            and self.first_attempt is not None
            and (now - self.first_attempt).total_seconds() < JOINING_SECONDS
        )

    def catching_up(self) -> bool:
        return self.current_complete is False or bool(self.pending_days)

    def lasting_backlog(self) -> bool:
        """Behind for longer than a burst takes: older days waiting, or run after run.

        A burst is caught up in a run or two (26-10-12); what is left after
        LASTING_RUNS is a node the collector does not keep up with.
        """

        return bool(self.pending_days) or (self.behind_runs or 0) >= LASTING_RUNS

    def stale_seconds(self, *, now: datetime) -> float | None:
        if self.last_success is None:
            return None
        return max(0.0, (now - self.last_success).total_seconds())

    def attempt_seconds(self, *, now: datetime) -> float | None:
        if self.last_attempt is None:
            return None
        return max(0.0, (now - self.last_attempt).total_seconds())

    def latest_attempt_failed(self) -> bool:
        return (
            self.outcome not in {"ok", "unknown"}
            and self.last_attempt is not None
            and (self.last_success is None or self.last_attempt >= self.last_success)
        )


@dataclass(frozen=True, slots=True)
class Reading:
    entries: tuple[Entry, ...]
    nodes: tuple[Freshness, ...]
    malformed: int
    unavailable: bool
    filter_error: str | None = None
    errors: tuple[FailedConnection, ...] = ()
    """The connections that failed before a request, when those were read (B570)."""
    dropped: int | None = 0
    """How many of those the collector did not keep in the window read, over its limit a minute.

    None where a search or an object narrowed the read: the collector counts
    by node and minute, not by what a connection named, so no part of its
    count is the narrowed one's (review 26-12-12, K1).
    """


class SearchSyntaxError(ValueError):
    """A bounded search expression that cannot be interpreted."""


@dataclass(frozen=True, slots=True)
class _Token:
    kind: Literal["term", "and", "or", "not", "left", "right"]
    value: str = ""
    bare: bool = False
    """A word as typed, not a quoted phrase: only two such may join into a protocol."""
    proxy: bool = False
    """`Proxy <name>`, as a row writes it: the object of that name and nothing else (B550)."""


@dataclass(frozen=True, slots=True)
class _Term:
    value: str
    proxy: bool = False


@dataclass(frozen=True, slots=True)
class _Not:
    value: _Expression


@dataclass(frozen=True, slots=True)
class _And:
    left: _Expression
    right: _Expression


@dataclass(frozen=True, slots=True)
class _Or:
    left: _Expression
    right: _Expression


type _Expression = _Term | _Not | _And | _Or


#
# What the timing line puts between a request's HTTP and TLS versions.
#
PROTOCOL_SEPARATOR = "·"


def _protocol_words(previous: _Token | None, word: str) -> str | None:
    """`TLS 1.3` and `HTTP 2` as two typed words, as the row writes them: one protocol term (B550).

    Only two bare words, the first naming the protocol, and only where together
    they are a version `protocol_match` knows; anything else stays two terms.
    """

    if (
        previous is None
        or not previous.bare
        or previous.value.casefold() not in ("tls", "tlsv", "http")
    ):
        return None
    for joined in (
        f"{previous.value} {word}",
        f"{previous.value}{word}",
        f"{previous.value}/{word}",
    ):
        if protocol_match(joined) is not None:
            return joined
    return None


def _tokens(query: str) -> tuple[_Token, ...]:
    result: list[_Token] = []
    position = 0
    while position < len(query):
        if query[position].isspace():
            position += 1
            continue
        if query[position] in "()":
            result.append(_Token("left" if query[position] == "(" else "right"))
            position += 1
        elif query[position] == '"':
            position += 1
            phrase: list[str] = []
            while position < len(query) and query[position] != '"':
                if query[position] == "\\" and position + 1 < len(query):
                    position += 1
                phrase.append(query[position])
                position += 1
            if position == len(query):
                raise SearchSyntaxError("The search has an unterminated quoted phrase.")
            position += 1
            if not phrase:
                raise SearchSyntaxError("A quoted search phrase cannot be empty.")
            result.append(_Token("term", "".join(phrase)))
        else:
            end = position
            while end < len(query) and not query[end].isspace() and query[end] not in "()":
                end += 1
            word = query[position:end]
            operator = word.casefold()
            if operator in {"and", "or", "not"}:
                kind = cast(Literal["and", "or", "not"], operator)
                result.append(_Token(kind))
            elif word == PROTOCOL_SEPARATOR:
                #
                # The dot between HTTP and TLS on the row (B550): a line copied
                # from the page searches for what it says, not for the dot.
                #
                pass
            elif (joined := _protocol_words(result[-1] if result else None, word)) is not None:
                result[-1] = _Token("term", joined)
            elif (
                result
                and result[-1].bare
                and result[-1].value.casefold() == "proxy"
                and NAME.fullmatch(word.lower())
            ):
                result[-1] = _Token("term", word.lower(), proxy=True)
            else:
                #
                # As written: `ilike` folds the pattern as it folds the text, in
                # the database's own locale, which Python's `lower` is not.
                #
                result.append(_Token("term", word, bare=True))
            position = end
        if len(result) > MAX_SEARCH_TOKENS:
            raise SearchSyntaxError("The search expression has too many parts.")
    return tuple(result)


class _Parser:
    def __init__(self, tokens: tuple[_Token, ...]) -> None:
        self.tokens = tokens
        self.position = 0
        self.depth = 0

    def parse(self) -> _Expression:
        if not self.tokens:
            return _Term("")
        expression = self._or()
        if self.position != len(self.tokens):
            raise SearchSyntaxError("The search expression has an unexpected closing parenthesis.")
        return expression

    def _peek(self, *kinds: str) -> bool:
        return self.position < len(self.tokens) and self.tokens[self.position].kind in kinds

    def _take(self) -> _Token:
        token = self.tokens[self.position]
        self.position += 1
        return token

    def _or(self) -> _Expression:
        expression = self._and()
        while self._peek("or"):
            self._take()
            expression = _Or(expression, self._and())
        return expression

    def _and(self) -> _Expression:
        expression = self._not()
        while self._peek("and", "term", "not", "left"):
            if self._peek("and"):
                self._take()
            expression = _And(expression, self._not())
        return expression

    def _not(self) -> _Expression:
        if self._peek("not"):
            self._take()
            return _Not(self._not())
        return self._atom()

    def _atom(self) -> _Expression:
        if self._peek("term"):
            token = self._take()
            return _Term(token.value, token.proxy)
        if self._peek("left"):
            self._take()
            self.depth += 1
            if self.depth > MAX_SEARCH_DEPTH:
                raise SearchSyntaxError("The search expression is nested too deeply.")
            if self._peek("right"):
                raise SearchSyntaxError("A parenthesized search expression cannot be empty.")
            expression = self._or()
            if not self._peek("right"):
                raise SearchSyntaxError("The search expression is missing a closing parenthesis.")
            self._take()
            self.depth -= 1
            return expression
        raise SearchSyntaxError("The search expression ends with an operator.")


def like_pattern(query: str) -> str:
    """A substring pattern that matches the text and nothing it could mean to LIKE.

    Not folded: the caller's `ilike` folds it, or the caller folds both sides in the
    database (`lower(value) like lower(pattern)`, which the trigram index answers).
    """

    escaped = query.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


type _Ip = ipaddress.IPv4Address | ipaddress.IPv6Address
type _Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def _plain(address: _Ip) -> _Ip:
    """An IPv4-mapped IPv6 address as the IPv4 address, as the rest of the interface reads one."""

    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _ip_term(value: str) -> _Ip | _Net | None:
    """The address or network a term is, or None; a network with a zone is refused.

    `fe80::%eth0/64` is a network Python reads and PostgreSQL does not, and a
    zone names an interface of one machine, which no client in a log has
    (review 26-11-01, P3-1). An address with a zone is text.
    """

    try:
        if "/" in value:
            if "%" in value:
                raise SearchSyntaxError("A network in the search cannot name an interface zone.")
            network = ipaddress.ip_network(value, strict=False)
            if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
                mapped = network.network_address.ipv4_mapped
                if mapped is not None:
                    return ipaddress.ip_network((mapped, network.prefixlen - 96))
            return network
        if "%" in value:
            return None
        return _plain(ipaddress.ip_address(value))
    except ValueError as exc:
        if isinstance(exc, SearchSyntaxError):
            raise
        return None


#
# The request ID's form, the generator's and the collector's (B523).
#
REQUEST_ID_TERM = re.compile(r"[A-Za-z0-9._:=+/-]{1,128}")
_TLS_TERM = re.compile(r"tls ?v?1\.([0-3])")
_HTTP_TERM = re.compile(r"http/(1\.[01]|[23](?:\.0)?)")


def protocol_match(value: str) -> tuple[str, str] | None:
    """The column and value a protocol term names: `tls1.2` is `("tls", "TLSv1.2")`, `HTTP/2` is `("http", "2.0")`."""

    term = value.strip().lower()
    if tls := _TLS_TERM.fullmatch(term):
        return "tls", f"TLSv1.{tls.group(1)}"
    if http := _HTTP_TERM.fullmatch(term):
        version = http.group(1)
        return "http", version if "." in version else f"{version}.0"
    return None


def client_match(value: str) -> tuple[str, list[str]] | None:
    """How a term names a client: `("address", texts)` or `("network", [cidr, ...])`, else None.

    An address is written the way the log writes it: an IPv4-mapped IPv6 address
    is the IPv4 address (as the rest of the interface reads one), and the log
    may carry either form, so both are asked for. A network is any `address/bits`
    and asked for in both forms too, so a network matches the mapped clients an
    address does and a mapped network the IPv4 ones (review 26-11-01, P3-2).
    """

    term = _ip_term(value)
    if term is None:
        return None
    if isinstance(term, ipaddress.IPv4Network):
        mapped = ipaddress.ip_network((f"::ffff:{term.network_address}", 96 + term.prefixlen))
        return "network", [str(term), str(mapped)]
    if isinstance(term, ipaddress.IPv6Network):
        return "network", [str(term)]
    if isinstance(term, ipaddress.IPv4Address):
        return "address", [str(term), f"::ffff:{term}"]
    return "address", [str(term)]


def _endpoint(text: str) -> tuple[str, str]:
    """A destination or a term as `(host, port)`: `host:port` or `[v6]:port`; the port may be empty."""

    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        return host, rest.removeprefix(":")
    host, separator, port = text.rpartition(":")
    return (host, port) if separator and ":" not in host else (text, "")


def _destination_term(value: str) -> _Ip | _Net | tuple[_Ip, str] | None:
    """What a term names as a destination: an address, a network, `(address, port)`, or None for text.

    One reading for both places a destination is searched - today's
    configuration (`_destinations`) and the address a row stored (A1) - so the
    two cannot tell a term apart differently. An address with a zone is text,
    as `_ip_term` reads one.
    """

    needle = value.lower()
    term = _ip_term(needle)
    if term is not None:
        return term
    host, port = _endpoint(needle)
    if not port or "%" in host:
        return None
    try:
        return _plain(ipaddress.ip_address(host)), port
    except ValueError:
        return None


def _destinations(
    value: str, addresses: Mapping[tuple[str, str, str], str]
) -> list[tuple[str, str, str]]:
    """The generated servers whose destination in today's configuration the term names.

    Only a row stored without an address is asked through these; a row that
    has one is searched by it (0133).

    A term that is an address names the destinations on that host and no
    other (`192.0.2.3` is not `192.0.2.33`); `address:port` the one destination;
    a network the hosts in it. Any other term is part of the text, as before
    (review 26-11-01, P2-2).
    """

    needle = value.lower()
    term = _destination_term(value)
    found = []
    for key, address in addresses.items():
        if term is None:
            if needle in address.lower():
                found.append(key)
            continue
        host, port = _endpoint(address.lower())
        try:
            actual = _plain(ipaddress.ip_address(host))
        except ValueError:
            continue
        if isinstance(term, ipaddress.IPv4Network | ipaddress.IPv6Network):
            hit = actual.version == term.version and actual in term
        elif isinstance(term, tuple):
            hit = actual == term[0] and port == term[1]
        else:
            hit = actual == term
        if hit:
            found.append(key)
    return found


def _stored_forms(address: _Ip, port: str) -> list[str]:
    """How the collector writes a destination (`_server_address`): an IPv4 one also as a mapped IPv6 one."""

    if isinstance(address, ipaddress.IPv4Address):
        return [f"{address}:{port}", f"[::ffff:{address}]:{port}"]
    return [f"[{address}]:{port}"]


def _stored_destination_sql(
    value: str, parameters: list[Any]
) -> tuple[sql.Composable | None, bool]:
    """The condition on the address a row stored (A1), and whether it settles the term for that row.

    Read as `_destinations` reads the configuration (P2-2): an address is
    that host on any port, `address:port` that one destination, other text a
    substring. Each is asked only of a row with an address: false, not null,
    of one without, so `not` still finds that row (as the rule's clause is
    asked), and each day's partial trigram index (0133) answers it. A network
    is not asked here: the column holds text, and
    `192.0.2.0/24` is no prefix of it at every length, so a network reads
    today's configuration only.

    The flag is True where the stored address answers the term outright (an
    address, with or without its port): a row that has one is then not also
    asked through today's configuration, whose `s2` may since have moved.
    """

    term = _destination_term(value)
    if isinstance(term, ipaddress.IPv4Network | ipaddress.IPv6Network):
        return None, False
    if term is None:
        parameters.append(like_pattern(value))
        return sql.SQL("(server_address is not null and server_address ilike %s)"), False
    if isinstance(term, tuple):
        forms = _stored_forms(*term)
        operator = sql.SQL("server_address = %s")
    else:
        forms = _stored_forms(term, "%")
        operator = sql.SQL("server_address like %s")
    parameters.extend(forms)
    either = sql.SQL(" or ").join(operator for _ in forms)
    return sql.SQL("(server_address is not null and ({}))").format(either), True


#
# Case is folded as HAProxy folds it: A to Z only (`lower` in the generator's
# `req.hdr(host),field(1,:),lower`). Python's `str.lower` and a UTF-8 locale's
# `lower()` both fold more - the Kelvin sign is a K to them and not to HAProxy -
# so neither is used for a name that is compared with what HAProxy decided (R12).
#
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def fold_host(text: str) -> str:
    """`text` in lower case, folding ASCII letters only, as HAProxy does."""

    return text.translate(ASCII_LOWER)


#
# The host a record names, without its port and in ASCII lower case. A later
# migration (0128) indexes exactly this expression, so it must stay
# byte-identical to what is written there: the planner uses an expression
# index only for the same expression.
#
HOST_PART = (
    "translate(split_part(host, ':', 1), "
    "'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
)


def _owned_sql(claim: Claim, parameters: list[Any]) -> sql.Composable:
    """The records of an object's backends and hostnames, as `Owners` reads one (B278, B550, B553).

    Its backends; or, in a frontend it is in, a hostname it claims there and a
    record that reached no backend of the cluster's (`Owners.of` decides a
    record by its backend alone), compared without its port and case as the
    Host header may carry both: an exact name, or a subdomain - one label then
    its suffix - less the exact names others claim under it in that frontend
    (`owned_hosts`' `!name`).
    """

    parameters.append(list(claim.backends))
    if not claim.frontends:
        return sql.SQL("backend = any(%s)")
    parameters.append(list(claim.known))
    groups: list[sql.Composable] = []
    for frontend, hosts in claim.frontends:
        names = [fold_host(host) for host in hosts if not host.startswith(("!", "*."))]
        excluded = [fold_host(host[1:]) for host in hosts if host.startswith("!")]
        patterns = [wildcard_expression(fold_host(host)) for host in hosts if host.startswith("*.")]
        parameters.extend((frontend, names, patterns, excluded))
        groups.append(
            sql.SQL(
                "(frontend = %s and ({host} = any(%s) or ({host} ~ any(%s) and not {host} = any(%s))))"
            ).format(host=sql.SQL(HOST_PART))
        )
    return sql.SQL("(backend = any(%s) or (not backend = any(%s) and ({})))").format(
        sql.SQL(" or ").join(groups)
    )


def _search_sql(
    expression: _Expression,
    parameters: list[Any],
    destinations: Mapping[tuple[str, str, str], str] | None = None,
    owners: Owners | None = None,
) -> sql.Composable:
    # Keep this expression byte-for-byte aligned with the per-partition
    # pg_trgm index created by migration 0030: the planner uses it only for
    # this exact expression, and only through `traffic_log_read` (0083).
    searchable = sql.SQL("(host || ' ' || path || ' ' || backend)")
    if isinstance(expression, _Term) and expression.proxy:
        #
        # `Proxy <name>`: that object's records, in each cluster that has one,
        # and nothing else - not text that happens to hold the name (B550).
        #
        wanted = expression.value
        claimed = owners.claims(lambda name: name == wanted) if owners else []
        return _owner_sql(claimed, parameters) if claimed else sql.SQL("false")
    if isinstance(expression, _Term):
        if not expression.value:
            return sql.SQL("true")
        #
        # A term is text to find: `_` and `%` are characters in a backend's
        # name or an encoded path, not LIKE's wildcards (review 2026-10-20, D1).
        #
        parameters.append(like_pattern(expression.value))
        found: list[sql.Composable] = [sql.SQL("{} ilike %s").format(searchable)]
        #
        # The client, which is a column of its own: an address is that client
        # (the index of 0111), a network every client in it, both as the
        # expression the index holds, which never fails on what a node wrote.
        # The text above is still searched, as a host can be an address.
        #
        client = client_match(expression.value)
        if client is not None:
            if client[0] == "address":
                found.append(sql.SQL("traffic_log_client_inet(client) = any(%s::inet[])"))
                parameters.append(client[1])
            else:
                found.append(
                    sql.SQL("({})").format(
                        sql.SQL(" or ").join(
                            sql.SQL("traffic_log_client_inet(client) <<= %s::inet")
                            for _ in client[1]
                        )
                    )
                )
                parameters.extend(client[1])
        #
        # The destination is the stored address (0133) where a row has one. For
        # a row from before, it is today's configuration: the generated names
        # the log carries (`s2`) are resolved before the query, and the servers
        # whose destination holds the term are asked for here. Only a reader
        # shown destinations is given them to search (`destinations`). One
        # hashed array of `cluster backend server` (no name holds a space): a
        # subplan per term made the planner's cost pass the point where
        # PostgreSQL compiles the query, which cannot be cancelled (P2-1).
        #
        #
        # A request ID, found exactly (0123's index); and a protocol a reader
        # names - `TLS1.2`, `"TLS 1.2"`, `HTTP/2` - as the value its column
        # holds (B523).
        #
        if REQUEST_ID_TERM.fullmatch(expression.value):
            found.append(sql.SQL("request_id = %s"))
            parameters.append(expression.value)
        protocol = protocol_match(expression.value)
        if protocol is not None:
            found.append(sql.SQL("{} = %s").format(sql.Identifier(protocol[0])))
            parameters.append(protocol[1])
        #
        # And where a row says it went (A1), for the same readers: read as the
        # configuration is, through each day's partial trigram index (0133).
        # Where that address settles the term, today's configuration is asked
        # only of the rows from before it was logged - as the row shows it.
        #
        stored_parameters: list[Any] = []
        stored, settles = (
            _stored_destination_sql(expression.value, stored_parameters)
            if destinations is not None
            else (None, False)
        )
        servers = _destinations(expression.value, destinations) if destinations else []
        if servers:
            mapped = sql.SQL("(cluster || ' ' || backend || ' ' || server) = any(%s::text[])")
            found.append(
                sql.SQL("(server_address is null and {})").format(mapped) if settles else mapped
            )
            parameters.append([" ".join(key) for key in servers])
        if stored is not None:
            found.append(stored)
            parameters.extend(stored_parameters)
        #
        # The rule a record names (B550), as the row's badge says it: only the
        # records with one, which 0128's `_rule_name` trigram index holds.
        #
        found.append(sql.SQL("(rule <> '' and rule ilike %s)"))
        parameters.append(like_pattern(expression.value))
        #
        # And the object a row names under *Proxy*: what is configuration, not
        # a column, asked for as the object filter asks (B550).
        #
        folded = expression.value.casefold()
        claimed = owners.claims(lambda name: folded in name) if owners else []
        if claimed:
            found.append(_owner_sql(claimed, parameters))
        return sql.SQL("({})").format(sql.SQL(" or ").join(found))
    if isinstance(expression, _Not):
        return sql.SQL("not ({})").format(
            _search_sql(expression.value, parameters, destinations, owners)
        )
    operator = sql.SQL(" and " if isinstance(expression, _And) else " or ")
    #
    # Wrapped as a whole: joined to the cluster, status and time with `and`, a
    # bare `a or b` would let `b` through every one of them.
    #
    return sql.SQL("(({}){}({}))").format(
        _search_sql(expression.left, parameters, destinations, owners),
        operator,
        _search_sql(expression.right, parameters, destinations, owners),
    )


def _owner_sql(claimed: Sequence[Claim], parameters: list[Any]) -> sql.Composable:
    pieces: list[sql.Composable] = []
    for claim in claimed:
        parameters.append(claim.cluster)
        pieces.append(sql.SQL("(cluster = %s and {})").format(_owned_sql(claim, parameters)))
    return sql.SQL("({})").format(sql.SQL(" or ").join(pieces))


def configured_server_addresses(
    cluster: str, proxies: Iterable[Proxy]
) -> dict[tuple[str, str, str], str]:
    """Destination in today's configuration behind each generated HAProxy server name.

    It is read for a row stored before the node logged the address it connected
    to (0133); a row that has one shows that.

    Generated backend members are positional: the first configured server is
    called ``s1``, the second ``s2``, and so on.  Keep the complete runtime
    backend in the key instead of trying to split it; object and backend names may
    themselves contain hyphens.

    Under the pool's own name, which the log rows carry.
    """

    result: dict[tuple[str, str, str], str] = {}
    for proxy in proxies:
        for pool, backend in proxy.backends.items():
            runtime_backend = backend_name(proxy, pool)
            for index, server in enumerate(backend.servers):
                host = f"[{server.host}]" if ":" in server.host else server.host
                address = f"{host}:{server.port}"
                result[(cluster, runtime_backend, server_name(index))] = address
    return result


@dataclass(frozen=True, slots=True)
class Claim:
    """What the object filter takes of one cluster: the objects' backends and, per frontend, their names.

    `known` is every backend any object of the cluster has: a record that
    reached one is decided by it alone, so no name is asked of it (B553).
    """

    cluster: str
    backends: tuple[str, ...]
    known: tuple[str, ...]
    frontends: tuple[tuple[str, tuple[str, ...]], ...]


@dataclass(frozen=True, slots=True)
class Owners:
    """Which stored object a traffic record belongs to, where that is certain (B550, B553).

    A backend name is unique in a cluster (the generator refuses two, and
    HAProxy two proxies of one name), so a record that reached one has its
    owner. A record refused or redirected before any backend carries its
    frontend's name instead, and only a hostname can say whose it was - in
    that frontend, as the generator routes it: an exact name first, then the
    `*.suffix` one label above it, among the objects written into that
    frontend (B278). The engine says which frontends an object is in, so a
    hostname is keyed on (cluster, frontend, name) and only generated frontends
    are in the table. A key two objects claim maps to "", which is no owner: a
    log row links to nothing rather than to a guess.

    It is today's configuration, as the destination of a row stored before the
    address was logged is: an object since removed owns nothing, and a name since moved points to its new owner.
    """

    backends: Mapping[tuple[str, str], str]
    hostnames: Mapping[tuple[str, str, str], str]

    def of(self, entry: Entry) -> str:
        owner = self.backends.get((entry.cluster, entry.backend))
        if owner is not None:
            return owner
        # Without its port, as the object filter compares it (`read_database`).
        host = fold_host(entry.host.partition(":")[0])
        owner = self.hostnames.get((entry.cluster, entry.frontend, host))
        if owner is not None:
            return owner
        label, dot, suffix = host.partition(".")
        if not label or not dot:
            return ""
        return self.hostnames.get((entry.cluster, entry.frontend, f"*.{suffix}"), "")

    def claims(self, wanted: Callable[[str], bool]) -> list[Claim]:
        """Per cluster, the backends and per frontend the hostnames of the objects `wanted` names.

        One entry per cluster for every object named together: an exact name
        claimed by one of them is theirs, and the `!name`s are only the names
        under their subdomains that no named object claims in that same
        frontend - so what the search finds is the rows `of` gives one of
        these objects (B550, B553).
        """

        backends: dict[str, set[str]] = {}
        for (cluster, backend), owner in self.backends.items():
            if owner and wanted(owner):
                backends.setdefault(cluster, set()).add(backend)
        own: dict[tuple[str, str], set[str]] = {}
        for (cluster, frontend, host), owner in self.hostnames.items():
            if owner and wanted(owner):
                own.setdefault((cluster, frontend), set()).add(host)
        others: dict[tuple[str, str], set[str]] = {key: set() for key in own}
        for (cluster, frontend, host), owner in self.hostnames.items():
            if (cluster, frontend) in own and not (owner and wanted(owner)):
                others[(cluster, frontend)].add(host)
        known: dict[str, set[str]] = {}
        for cluster, backend in self.backends:
            known.setdefault(cluster, set()).add(backend)
        return [
            Claim(
                cluster,
                tuple(sorted(backends.get(cluster, ()))),
                tuple(sorted(known.get(cluster, ()))),
                tuple(
                    (frontend, owned_hosts(sorted(own[key]), sorted(others[key])))
                    for key in sorted(own)
                    for frontend in (key[1],)
                    if key[0] == cluster
                ),
            )
            for cluster in sorted({*backends, *(key[0] for key in own)})
        ]


def claim[K: tuple[str, ...]](table: dict[K, str], key: K, owner: str) -> None:
    """Note one object's claim on a key; a key two objects claim is nobody's."""

    table[key] = owner if table.get(key, owner) == owner else ""


#
# The settings group a record's rule answers to on its object (B550), for
# every name the generator writes itself (`RESERVED_RULE_NAMES`, held to this
# table by a test). Any other name is one of the object's own access rules.
# An empty group is a check with no setting of its own: the dot-segment and
# control-character refusal follows the rules and path limits it protects.
# `blocked` is the object page's *Blocked addresses*, not a form group.
#
RULE_GROUPS: Mapping[str, str] = {
    "deny-from": "access",
    "deny-paths": "access",
    "query-chars": "access",
    "path-length": "limits",
    "query-length": "limits",
    "body-limit": "limits",
    "body-unbounded": "limits",
    "crs": "waf",
    "vpatch": "waf",
    "waf-body": "waf",
    "waf-engine": "waf",
    "dynamic-block": "blocked",
    "path-dots": "",
    "path-chars": "",
}


def rule_group(rule: str) -> str:
    """Where the setting behind a record's `name:mode` rule lives; empty where nowhere."""

    name = rule.partition(":")[0]
    if not name:
        return ""
    if name in RULE_GROUPS:
        return RULE_GROUPS[name]
    family, slash, _reason = name.partition("/")
    if slash:
        return RULE_GROUPS.get(family, "")
    return "access"


def resolve_server_addresses(
    reading: Reading, addresses: Mapping[tuple[str, str, str], str]
) -> Reading:
    """Replace a generated ``sN`` alias with today's configured destination.

    Prefer the configured name and port, which may have changed since the request.
    Fall back to the stored address when the alias has no mapping.

    A named server from unmanaged HAProxy configuration remains useful and is
    left alone.  An unresolved generated alias is omitted: ``s3`` without the
    configuration that gave it meaning is not a destination and must not be
    presented as one.
    """

    entries = tuple(_resolved_server(entry, addresses) for entry in reading.entries)
    return replace(reading, entries=entries)


def _resolved_server(entry: Entry, addresses: Mapping[tuple[str, str, str], str]) -> Entry:
    # Prefer configured DNS names for display. Searches still use the logged address.
    if not POSITIONAL_SERVER.fullmatch(entry.server):
        return entry
    destination = addresses.get((entry.cluster, entry.backend, entry.server))
    return replace(entry, server=destination or entry.server_address or "")


def _owned(entry: Entry, owners: Owners | None) -> Entry:
    owner = "" if owners is None else owners.of(entry)
    return replace(entry, proxy=owner) if owner else entry


def _stamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _freshness(path: Path, cluster: str, node: str) -> Freshness:
    """Read one node's collector metadata, or say the collector left none."""

    try:
        raw = _read_bounded(path, maximum=MAX_META_BYTES)
        value = json.loads(raw)
    except (OSError, UnicodeError, ValueError):
        return Freshness(cluster, node, None, None, "unknown")
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        return Freshness(cluster, node, None, None, "unknown")
    outcome = value.get("outcome")
    complete = value.get("current_complete")
    remaining = value.get("remaining_bytes")
    pending = value.get("pending_days")
    behind = value.get("behind_runs")
    reason = value.get("budget_reason")
    waf = value.get("waf_outcome")
    return Freshness(
        cluster=cluster,
        node=node,
        last_attempt=_stamp(value.get("last_attempt")),
        last_success=_stamp(value.get("last_success")),
        outcome=outcome if isinstance(outcome, str) and len(outcome) <= 64 else "unknown",
        current_complete=complete if isinstance(complete, bool) else None,
        remaining_bytes=remaining
        if type(remaining) is int and 0 <= remaining <= 2**63 - 1
        else None,
        pending_days=pending if type(pending) is int and 0 <= pending <= 90 else None,
        behind_runs=behind if type(behind) is int and 0 <= behind <= 2**31 else None,
        first_attempt=_stamp(value.get("first_attempt")),
        budget_reason=reason if reason in {"share", "volume"} else None,
        waf_outcome=waf
        if isinstance(waf, str) and re.fullmatch(r"[a-z]{1,16}", waf) is not None
        else None,
        waf_last_success=_stamp(value.get("waf_last_success")),
        import_paused=value.get("import_paused") is True,
        gaps=_gaps(value.get("gaps")),
    )


RECENT_GAP_DAYS = 2
_GAP_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _gaps(value: Any) -> tuple[tuple[str, int, int], ...]:
    """The collector's per-day counts, kept to what has the form of one."""

    if not isinstance(value, dict):
        return ()
    found: list[tuple[str, int, int]] = []
    for day, entry in sorted(value.items())[:90]:
        if not isinstance(day, str) or _GAP_DAY.fullmatch(day) is None:
            continue
        if not isinstance(entry, dict):
            continue
        skipped, lost = entry.get("skipped"), entry.get("lost")
        if (
            type(skipped) is int
            and type(lost) is int
            and 0 <= skipped <= 2**62
            and 0 <= lost <= 2**62
            and (skipped or lost)
        ):
            found.append((day, skipped, lost))
    return tuple(found)


def _read_bounded(path: Path, *, maximum: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        return os.read(descriptor, maximum)
    finally:
        os.close(descriptor)


def _targets(directory: Path, clusters: tuple[str, ...]) -> tuple[list[tuple[str, str]], bool]:
    """Every cluster/node the collector left metadata for.

    A node that has never answered has metadata and no rows. Listing only the
    nodes with rows would drop exactly the node an operator most needs to see.
    """

    found: set[tuple[str, str]] = set()
    unavailable = False
    for cluster in clusters:
        try:
            names = sorted(
                item.name for item in file_state.glob(directory, f"{cluster}--*{META_SUFFIX}")
            )
        except OSError:
            unavailable = True
            continue
        for name in names:
            node = name[len(f"{cluster}--") : -len(META_SUFFIX)]
            if NODE_ID.fullmatch(node):
                found.add((cluster, node))
    return sorted(found)[:MAX_NODES], unavailable


def owned_hosts(hostnames: Sequence[str], others: Iterable[str]) -> tuple[str, ...]:
    """One object's names for the log filter: its own, and `!name` for each name it yields (B278)."""

    patterns = [name for name in hostnames if name.startswith("*.")]
    yielded = sorted(
        {
            name
            for name in others
            if not name.startswith("*.") and any(wildcard_matches(p, name) for p in patterns)
        }
    )
    return (*hostnames, *(f"!{name}" for name in yielded))


#
# A request the engine judged an attack, refused or only logged, with the
# transaction ID that names its object: what a card's *Blocked N requests*
# counts (`db.waf_verdicts`) and what its link lists.
#
WAF_JUDGED = "rule in ('crs:log', 'crs:deny', 'vpatch:log', 'vpatch:deny') and waf_id <> ''"


def waf_condition(waf: str) -> tuple[str, tuple[str, ...]] | None:
    """The SQL condition on `rule` for a `waf` choice, and its parameters; None for every request.

    One place for what the log lists and what the WAF page's Requests tab
    counts (review 2026-12-06 R04): `hits` is every request a rule met, a
    request the client cancelled while the WAF checked it left out (B434,
    26-11-02: it carries a rule name since a rule closes it, but no rule
    decided anything); `observed` is a request let through that only an
    observed level found something in (B557); `blocking` is every hit but
    that: what a rule refused or would have refused; `patches` is a request the
    record names a virtual patch for (B628); `judged` is `WAF_JUDGED`, an
    access rule's refusals left out; `crs` is what the rule set alone refused or
    would have refused, the page's *CRS blocking*; `none` is the rest.
    """

    cancelled = f"{WAF_INTERRUPTED}:%"
    if waf == "hits":
        return "rule <> '' and rule not like %s", (cancelled,)
    if waf == "observed":
        return "rule = %s", (WAF_OBSERVED,)
    if waf == "patches":
        return "rule in (%s, %s)", ("vpatch:deny", "vpatch:log")
    if waf == "crs":
        return "rule in (%s, %s)", ("crs:deny", "crs:log")
    if waf == "judged":
        return WAF_JUDGED, ()
    if waf == "blocking":
        return "rule <> '' and rule not like %s and rule <> %s", (cancelled, WAF_OBSERVED)
    if waf == "none":
        return "(rule = '' or rule like %s)", (cancelled,)
    return None


def rule_action(rule: str) -> str:
    """What a traffic record's `name:mode` rule did: `denied`, `logged`, `observed`, or empty for none.

    One word per mode (review 2026-12-06 R06), for the API, the export and the
    cell's title. `observed` is the WAF engine's `crs:observe`: a request let
    through that only an observed level found something in, which is not the
    `log` mode.
    """

    if not rule:
        return ""
    if rule == WAF_OBSERVED:
        return "observed"
    return "denied" if rule.endswith(":deny") else "logged"


def read_database(
    connection: Connection[Any],
    directory: Path,
    clusters: tuple[str, ...],
    *,
    limit: int = 500,
    cluster: str = "",
    status: str = "",
    substring: str = "",
    from_at: datetime | None = None,
    to_at: datetime | None = None,
    server_addresses: Mapping[tuple[str, str, str], str] | None = None,
    waf: str = "",
    waf_object: str = "",
    owned: Sequence[Claim] | None = None,
    before: tuple[datetime, int, str, bytes] | None = None,
    inserted_after: datetime | None = None,
    owners: Owners | None = None,
) -> Reading:
    """Read indexed rows while retaining the collector's per-node freshness files.

    `waf` narrows to the requests a rule met (`hits`), refused or would have
    refused (`blocking`), only an observed WAF level found something in
    (`observed`), or no rule met (`none`); empty is every request (Fas 21,
    B557). See `waf_condition`.

    `waf_object` narrows to the object the engine's transaction ID names, as
    `db.waf_verdicts` counts it.

    `owned` narrows to one object (26-10-10): its backends, and its hostnames
    in the frontends it is written into for the requests refused or redirected
    before any backend - an access rule, a dynamic block, the WAF - which carry
    the frontend's name instead. A name is compared without its port and case,
    as the Host header may carry both. It is what `Owners.claims` returns.

    `before` is the place a page ended at - a row's time, request number, node
    and own identity - and the rows read are those after it in the order shown, so a page
    that follows another neither repeats a row nor drops one that shares the
    time (26-11-01).

    `inserted_after` narrows to the rows stored after that time, whatever time
    they carry: the way to follow the log without missing a row a node
    delivered late (T08).

    `owners` names each row's object where that is certain (B550).
    """

    wanted = (cluster,) if cluster else clusters
    if cluster and cluster not in clusters:
        return Reading((), (), 0, False)
    status_code = int(status) if is_digits(status) and len(status) == 3 else None
    status_class = (
        int(status[0]) if len(status) == 3 and status[1:] == "xx" and is_digits(status[0]) else None
    )
    if status and status_code is None and status_class is None:
        return Reading((), (), 0, False)
    try:
        expression = _Parser(_tokens(substring[:200])).parse()
    except SearchSyntaxError as exc:
        return Reading((), (), 0, False, str(exc))

    conditions: list[sql.Composable] = [sql.SQL("cluster = any(%s)")]
    parameters: list[Any] = [list(wanted)]
    if status_code is not None:
        conditions.append(sql.SQL("status = %s"))
        parameters.append(status_code)
    elif status_class is not None:
        conditions.append(sql.SQL("status between %s and %s"))
        parameters.extend((status_class * 100, status_class * 100 + 99))
    if substring:
        try:
            conditions.append(_search_sql(expression, parameters, server_addresses, owners))
        except SearchSyntaxError as exc:
            return Reading((), (), 0, False, str(exc))
    if owned is not None:
        conditions.append(_owner_sql(owned, parameters) if owned else sql.SQL("false"))
    #
    # A request the client cancelled while the WAF was checking it carries a
    # rule name, since a rule closes it, but no rule decided anything: it is not
    # a hit (B434, 26-11-02). It stays in the log, under "no rule hits".
    #
    narrowed = waf_condition(waf)
    if narrowed is not None:
        conditions.append(sql.SQL(narrowed[0]))
        parameters.extend(narrowed[1])
    if waf_object:
        conditions.append(sql.SQL("split_part(waf_id, '.', 1) = %s"))
        parameters.append(waf_object)
    if from_at is not None:
        conditions.append(sql.SQL("occurred_at >= %s"))
        parameters.append(from_at)
    if to_at is not None:
        conditions.append(sql.SQL("occurred_at <= %s"))
        parameters.append(to_at)
    if inserted_after is not None:
        conditions.append(sql.SQL("inserted_at > %s"))
        parameters.append(inserted_after)
    if before is not None:
        conditions.append(
            sql.SQL("(occurred_at, request_number, node, event_id) < (%s, %s, %s, %s)")
        )
        parameters.extend(before)
    parameters.append(min(max(limit, 1), 10_000))
    statement = sql.SQL("""
        select cluster, node, occurred_at as at, request_number as request,
               client, method, host, path, frontend, backend, server, status,
               request_time, queue_time, connect_time, response_time, total_time, bytes,
               rule, termination, event_id as event, inserted_at, request_id, tls, http,
               server_address
          from traffic_log_read
         where {}
         order by occurred_at desc, request_number desc, node desc, event_id desc
         limit %s
    """).format(sql.SQL(" and ").join(conditions))
    with connection.cursor(row_factory=class_row(Entry)) as cursor:
        cursor.execute(statement, parameters)
        entries = tuple(
            _owned(_resolved_server(row, server_addresses or {}), owners)
            for row in cursor.fetchall()
        )

    return replace(read_freshness(directory, tuple(wanted)), entries=entries)


#
# The text a term is looked for in among the connection errors: byte for byte
# the expression 0130's per-partition trigram index holds, or the planner
# cannot use it.
#
ERROR_SEARCHABLE = "(name || ' ' || error || ' ' || tls_error)"
#
# The name the client asked for in ASCII lower case, as a hostname is compared.
#
NAME_PART = "translate(name, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"


def _named_sql(claimed: Sequence[Claim], parameters: list[Any]) -> sql.Composable:
    """The connection errors that asked an object for one of its names, in a frontend it is in.

    A failed connection reached no backend, so only the name it asked for can
    say whose it was: the hostnames `Owners.claims` gives, compared as
    `_owned_sql` compares a request's host.
    """

    pieces: list[sql.Composable] = []
    for claim in claimed:
        for frontend, hosts in claim.frontends:
            names = [fold_host(host) for host in hosts if not host.startswith(("!", "*."))]
            excluded = [fold_host(host[1:]) for host in hosts if host.startswith("!")]
            patterns = [
                wildcard_expression(fold_host(host)) for host in hosts if host.startswith("*.")
            ]
            parameters.extend((claim.cluster, frontend, names, patterns, excluded))
            pieces.append(
                sql.SQL(
                    "(cluster = %s and frontend = %s and ({name} = any(%s)"
                    " or ({name} ~ any(%s) and not {name} = any(%s))))"
                ).format(name=sql.SQL(NAME_PART))
            )
    return sql.SQL("({})").format(sql.SQL(" or ").join(pieces)) if pieces else sql.SQL("false")


def _error_search_sql(
    expression: _Expression, parameters: list[Any], owners: Owners | None
) -> sql.Composable:
    """The search over the connection errors: the name asked for, the reason, the client, a status."""

    if isinstance(expression, _Term) and expression.proxy:
        wanted = expression.value
        return _named_sql(owners.claims(lambda name: name == wanted) if owners else [], parameters)
    if isinstance(expression, _Term):
        if not expression.value:
            return sql.SQL("true")
        parameters.append(like_pattern(expression.value))
        found: list[sql.Composable] = [sql.SQL(f"{ERROR_SEARCHABLE} ilike %s")]
        client = client_match(expression.value)
        if client is not None:
            if client[0] == "address":
                found.append(sql.SQL("traffic_log_client_inet(client) = any(%s::inet[])"))
                parameters.append(client[1])
            else:
                found.append(
                    sql.SQL("({})").format(
                        sql.SQL(" or ").join(
                            sql.SQL("traffic_log_client_inet(client) <<= %s::inet")
                            for _ in client[1]
                        )
                    )
                )
                parameters.extend(client[1])
        #
        # A request HAProxy could not read is shown by its status (B575): 400
        # finds it, as the row says it.
        #
        if is_digits(expression.value) and len(expression.value) == 3:
            found.append(sql.SQL("(error_code = 0 and status = %s)"))
            parameters.append(int(expression.value))
        folded = expression.value.casefold()
        claimed = owners.claims(lambda name: folded in name) if owners else []
        if claimed:
            found.append(_named_sql(claimed, parameters))
        return sql.SQL("({})").format(sql.SQL(" or ").join(found))
    if isinstance(expression, _Not):
        return sql.SQL("not ({})").format(_error_search_sql(expression.value, parameters, owners))
    operator = sql.SQL(" and " if isinstance(expression, _And) else " or ")
    return sql.SQL("(({}){}({}))").format(
        _error_search_sql(expression.left, parameters, owners),
        operator,
        _error_search_sql(expression.right, parameters, owners),
    )


def read_connection_errors(
    connection: Connection[Any],
    directory: Path,
    clusters: tuple[str, ...],
    *,
    limit: int = 500,
    cluster: str = "",
    substring: str = "",
    from_at: datetime | None = None,
    to_at: datetime | None = None,
    owned: Sequence[Claim] | None = None,
    before: tuple[datetime, str, bytes] | None = None,
    inserted_after: datetime | None = None,
    owners: Owners | None = None,
) -> Reading:
    """The connections that failed before a request, newest first, and how many were not kept (B570).

    Read as `read_database` reads the requests: the same clusters, search
    language, window and freshness. `owned` narrows to the names one object
    serves (`_named_sql`). `before` is the place a page ended at - a row's
    time, node and own identity. `dropped` is what the collector counted and
    did not keep, over its limit a minute, in the clusters and window read:
    every minute the window touches, its first included; None where a search
    or an object narrowed the read.
    """

    wanted = (cluster,) if cluster else clusters
    if cluster and cluster not in clusters:
        return Reading((), (), 0, False)
    try:
        expression = _Parser(_tokens(substring[:200])).parse()
    except SearchSyntaxError as exc:
        return Reading((), (), 0, False, str(exc))
    conditions: list[sql.Composable] = [sql.SQL("cluster = any(%s)")]
    parameters: list[Any] = [list(wanted)]
    if substring:
        try:
            conditions.append(_error_search_sql(expression, parameters, owners))
        except SearchSyntaxError as exc:
            return Reading((), (), 0, False, str(exc))
    if owned is not None:
        conditions.append(_named_sql(owned, parameters))
    window: list[sql.Composable] = []
    window_parameters: list[Any] = []
    if from_at is not None:
        conditions.append(sql.SQL("occurred_at >= %s"))
        parameters.append(from_at)
        window.append(sql.SQL("minute >= date_trunc('minute', %s::timestamptz)"))
        window_parameters.append(from_at)
    if to_at is not None:
        conditions.append(sql.SQL("occurred_at <= %s"))
        parameters.append(to_at)
        window.append(sql.SQL("minute <= %s"))
        window_parameters.append(to_at)
    if inserted_after is not None:
        conditions.append(sql.SQL("inserted_at > %s"))
        parameters.append(inserted_after)
    if before is not None:
        conditions.append(sql.SQL("(occurred_at, node, event_id) < (%s, %s, %s)"))
        parameters.extend(before)
    parameters.append(min(max(limit, 1), 10_000))
    statement = sql.SQL("""
        select cluster, node, occurred_at as at, client, client_port, frontend, address, port,
               name, error, error_code, tls_error, handshake_time, status, termination,
               offered_versions, offered_ciphers, event_id as event, inserted_at
          from connection_error_read
         where {}
         order by occurred_at desc, node desc, event_id desc
         limit %s
    """).format(sql.SQL(" and ").join(conditions))
    counted = sql.SQL(
        "select coalesce(sum(dropped), 0)::bigint from connection_error_minute"
        " where cluster = any(%s){}"
    ).format(sql.SQL("").join(sql.SQL(" and ") + piece for piece in window))
    with connection.cursor(row_factory=class_row(FailedConnection)) as cursor:
        cursor.execute(statement, parameters)
        errors = tuple(cursor.fetchall())
    dropped: int | None = None
    if not substring and owned is None:
        with connection.cursor() as cursor:
            cursor.execute(counted, [list(wanted), *window_parameters])
            row = cursor.fetchone()
        dropped = int(row[0]) if row else 0
    return replace(read_freshness(directory, tuple(wanted)), errors=errors, dropped=dropped)


def read_freshness(directory: Path, clusters: tuple[str, ...]) -> Reading:
    """The collector's per-node freshness files alone, without a row of the log.

    What the log page's warning says, read on its own so the page can ask
    again every few seconds without querying the table (26-10-12).
    """

    targets, unavailable = _targets(directory, clusters)
    nodes = tuple(
        _freshness(directory / f"{cluster_id}--{node}{META_SUFFIX}", cluster_id, node)
        for cluster_id, node in targets
    )
    return Reading((), nodes, 0, unavailable)
