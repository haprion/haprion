"""Asking the nodes whether a health check would reach a pool.

The question is worth asking from a node and nowhere else. A node is what
connects to a pool - from the address the object leaves from, through whatever
firewall stands between the two - and a probe run on the management host proves
a path no traffic takes. So this module builds a request, hands it to each node
over SSH, and reports what came back without believing any of it too readily.

Which nodes
-----------
Both, unless the object names a source address, in which case the node that
carries that address is still both of them: the source is a cluster-wide
address that either node may hold, and asking both is what shows the difference
between "the pool is reachable" and "the pool is reachable from the node that
happens to own the address today". Two answers are the answer.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from haprion import node_ssh
from haprion.config import DeployIdentity, Node
from haprion.ipvs_config import UDP_CONNECT_TIMEOUT
from haprion.proxy_model import TCP_SERVICE_CHECKS
from haprion.tls_policy import DEFAULT_MIN_VERSION

#
# Version 1 asks a GET over HTTP/1.x, which every node package understands.
# Version 2 may also ask another method or HTTP/2, and is sent only when a target
# does: a node on the older package ignores fields it does not know and would
# answer a HEAD or HTTP/2 question as a plain GET, green. It refuses a version it
# does not know instead (the texts in `OLD_NODE_REFUSALS`), so plain GET checks keep
# working against it and the others say why they cannot.
#
SCHEMA_VERSION = 1
SCHEMA_VERSION_WITH_METHOD_AND_HTTP2 = 2
#
# Version 3 may also ask an ldap or smtp check, a tcp check's exchange, or any
# check that sends the PROXY header.
#
SCHEMA_VERSION_WITH_EXCHANGES = 3
#
# How a node of each earlier package refuses a version it does not know, and
# what it is that it cannot test.
#
OLD_NODE_REFUSALS = {
    f"schema_version must be {SCHEMA_VERSION}": (
        "HEAD, OPTIONS, HTTP/2, LDAP, SMTP, Send and Expect or PROXY protocol"
    ),
    "schema_version must be 1 or 2": "LDAP, SMTP, Send and Expect or PROXY protocol",
}


#
# The node bounds these as well, and that is not redundant. This bound protects
# the node from a manager that asks for too much; the node's bound protects it
# from a client holding the key, which may not be this code.
#
MAX_TARGETS = 20
MAX_ANSWER_BYTES = 256 * 1024
DEFAULT_TIMEOUT_MS = 2000
#
# How long a udp check waits for a refusal: keepalived's `connect_timeout` for
# `UDP_CHECK`, which `ipvs_config` writes (Fas 19b B5). Shorter, and a host
# that is gone - reported only once the node's own ARP gives up - reads as up.
#
UDP_WAIT_MS = int(UDP_CONNECT_TIMEOUT) * 1000
#
# The codes dnsdist's `mustResolve` fails as well as SERVFAIL, which the node
# fails for every dns check (measured on dnsdist 2.1.4, 26-12-23: a NOERROR
# without an answer still counts).
#
UNRESOLVED_RCODES = {3: "NXDOMAIN", 5: "REFUSED"}


@dataclass(frozen=True, slots=True)
class Target:
    """One server, and what a check against it would be."""

    host: str
    port: int
    type: str = "tcp"
    tls: bool = False
    verify: bool = False
    path: str = "/"
    host_header: str = ""
    method: str = "GET"
    """An http check's method (B517 p. 3): the request the node sends is the check's."""
    http2: bool = False
    """An http check over HTTP/2 (B517 p. 14): the node asks with curl and holds HTTP/1.1 a failure."""
    min_version: str = DEFAULT_MIN_VERSION
    """The oldest handshake this check may use, as HAProxy would name it.

    The object's policy, not the probe's own. HAProxy will reach the pool under
    what the object says, so a probe holding a different floor would answer a
    question nobody asked - and the answer people act on is "the pool is down"
    when it is only unreachable from here.
    """

    ca: str = ""
    """The CA the pool is verified against (B276); empty for the node's own trust.

    The id only: the CA itself travels once per request, in `authorities`.
    """

    query_name: str = ""
    query_type: str = ""
    address: str = ""
    """For a dns check, the address the manager's resolver gave `host` (B253).

    dnsdist asks the address the publish looked up, never the name, so the
    probe asks that address too; `host` is kept so the answer reads as the
    server the person wrote. Empty when `host` is already an address.
    """

    must_resolve: bool = False
    """For a dns check, whether NXDOMAIN and REFUSED fail it (B635).

    Not part of the request: the node reports the code it was answered, and
    the verdict is reached here, so a node on an older package is judged by
    the same rule.
    """

    over_tcp: bool = False
    """For a dns check, whether the node asks over TCP too (26-12-25).

    A node on an older package does not know the field, and answers for UDP
    alone.
    """

    send: str = ""
    expect: str = ""
    helo: str = ""
    """A tcp check's exchange and an smtp check's name, asked of the node in the check's place."""
    proxy_protocol: bool = False
    """Whether the check sends the PROXY header first, as the pool's servers expect."""

    greeting: bool = False
    """Whether any TLS answer passes, an alert too (`check_policy.only_greets`).

    Sent under any version: a node that does not know it holds the server to a
    whole handshake, which is stricter and never a false *up*.
    """

    @property
    def announced(self) -> bool:
        """Whether the node has to send the header: a bare connection is up without it."""

        return self.proxy_protocol and (self.type != "tcp" or self.tls or bool(self.expect))

    @property
    def schema_version(self) -> int:
        """The oldest request version that can say all of this."""

        if self.type in TCP_SERVICE_CHECKS or self.expect or self.announced:
            return SCHEMA_VERSION_WITH_EXCHANGES
        if self.method != "GET" or self.http2:
            return SCHEMA_VERSION_WITH_METHOD_AND_HTTP2
        return SCHEMA_VERSION

    def request(self) -> dict[str, Any]:
        request: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "type": self.type,
            "tls": self.tls,
            "verify": self.verify,
            "path": self.path,
            "host_header": self.host_header,
            "method": self.method,
            "http2": self.http2,
            "min_version": self.min_version,
        }
        if self.ca:
            request["ca"] = self.ca
        for key, value in (("send", self.send), ("expect", self.expect), ("helo", self.helo)):
            if value:
                request[key] = value
        if self.announced:
            request["proxy_protocol"] = True
        if self.greeting:
            request["greeting"] = True
        if self.type == "dns":
            request.update(
                query_name=self.query_name, query_type=self.query_type, address=self.address
            )
            if self.over_tcp:
                request["over_tcp"] = True
        return request


@dataclass(frozen=True, slots=True)
class Certificate:
    """The certificate a TLS server presented to the node's probe (B496 nr 9).

    What the node read from it, nothing more: no chain, no key, no
    fingerprint. Each field may be missing from what it said.
    """

    subject: str | None
    names: tuple[str, ...]
    issuer: str | None
    not_after: str | None
    """ISO 8601 UTC, `YYYY-MM-DDTHH:MM:SSZ`."""
    version: str | None
    """The TLS version the handshake settled on, as Python names it (`TLSv1.3`)."""

    def as_dict(self) -> dict[str, object]:
        return {
            "subject": self.subject,
            "names": list(self.names),
            "issuer": self.issuer,
            "not_after": self.not_after,
            "version": self.version,
        }


@dataclass(frozen=True, slots=True)
class OverTcp:
    """What a dns server answered over TCP, beside the check's own answer over UDP."""

    ok: bool
    status: int | None
    error: str | None

    def as_dict(self) -> dict[str, object]:
        return {"ok": self.ok, "status": self.status, "error": self.error}


def read_over_tcp(value: object) -> OverTcp | None:
    if not isinstance(value, Mapping):
        return None
    return OverTcp(
        ok=value.get("ok") is True,
        status=_count(value.get("status")),
        error=_text(value.get("error")),
    )


@dataclass(frozen=True, slots=True)
class Reached:
    """What one node said about one server."""

    host: str
    port: int
    ok: bool
    status: int | None
    error: str | None
    ms: int | None
    certificate: Certificate | None = None
    """None for a check without TLS, a handshake that failed, or a node older than the field."""
    tcp: OverTcp | None = None
    """None for a check that is not dns, or not asked over TCP."""


@dataclass(frozen=True, slots=True)
class NodeAnswer:
    """One node's whole answer, including its failure to give one."""

    node: str
    reachable: bool
    error: str | None
    results: tuple[Reached, ...]
    #
    # Whether this node carries the source address the object leaves from, and
    # could therefore answer at all. `None` is a node whose script predates the
    # field: it said nothing, which is never read as "no".
    #
    source_held: bool | None = None


def build_request(
    targets: Sequence[Target],
    *,
    source: str = "",
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    authorities: Mapping[str, str] | None = None,
) -> str:
    """The JSON one node is handed. Refuses here what the node would refuse.

    `authorities` are the CAs the targets name, by id, as PEM (B276): sent with
    the request rather than read on the node, whose certificate directory holds
    private keys the unprivileged probe account must not reach (26-10-12).
    """

    if not targets:
        raise ValueError("a probe needs at least one target")
    if len(targets) > MAX_TARGETS:
        raise ValueError(f"at most {MAX_TARGETS} targets may be probed at once")
    named = {target.ca for target in targets if target.ca}
    sent = dict(authorities or {})
    if named - set(sent):
        raise ValueError(f"the CA {sorted(named - set(sent))[0]} is named but not sent")
    payload: dict[str, Any] = {
        "schema_version": max(target.schema_version for target in targets),
        "source": source,
        "timeout_ms": timeout_ms,
        "targets": [target.request() for target in targets],
    }
    if named:
        payload["authorities"] = {key: sent[key] for key in sorted(named)}
    return json.dumps(payload, separators=(",", ":"), sort_keys=True)


def ask_node(
    node: Node, identity: DeployIdentity, request: str
) -> subprocess.CompletedProcess[str]:
    """One node, asked over its forced command. The request is stdin."""

    return node_ssh.run_bounded(
        node_ssh.ssh_argv(
            identity.key,
            identity.user,
            node.mgmt_host,
            connect_timeout=node_ssh.STATUS_CONNECT_TIMEOUT_SECONDS,
        ),
        request=request,
        timeout=30,
        max_bytes=MAX_ANSWER_BYTES,
    )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _count(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


#
# The node's reading of a certificate is held to its own bounds again here: the
# node is not trusted to have kept them, and the page shows these as text.
#
MAX_CERTIFICATE_TEXT = 255
MAX_CERTIFICATE_NAMES = 10
NOT_AFTER = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
VERSIONS = frozenset({"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"})


def _shown(value: object) -> str | None:
    if not isinstance(value, str) or not value or len(value) > MAX_CERTIFICATE_TEXT:
        return None
    return value if value.isprintable() else None


def _date(value: object) -> str | None:
    """The node's expiry when it is a date that exists: the page reads it as one."""

    if not isinstance(value, str) or not NOT_AFTER.fullmatch(value):
        return None
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return value


def read_certificate(value: object) -> Certificate | None:
    """The node's reading of a certificate, each field within its bounds or None."""

    if not isinstance(value, Mapping):
        return None
    names = value.get("names")
    not_after = value.get("not_after")
    version = value.get("version")
    return Certificate(
        subject=_shown(value.get("subject")),
        names=tuple(
            shown
            for name in (names if isinstance(names, list) else ())[:MAX_CERTIFICATE_NAMES]
            if (shown := _shown(name)) is not None
        ),
        issuer=_shown(value.get("issuer")),
        not_after=_date(not_after),
        version=version if version in VERSIONS else None,
    )


def read_answer(node: str, completed: subprocess.CompletedProcess[str]) -> NodeAnswer:
    """What the node said, or why nothing usable came back.

    A node that could not be reached, answered nothing, or answered something
    this cannot read is one node with no answer - never an answer that the pool
    is unreachable. The two look identical on a page that does not separate
    them, and they lead to opposite actions.
    """

    if completed.returncode != 0 and not completed.stdout.strip():
        return NodeAnswer(
            node=node, reachable=False, error="the node could not be reached", results=()
        )
    if len(completed.stdout) > MAX_ANSWER_BYTES:
        return NodeAnswer(
            node=node, reachable=False, error="the node answered with too much", results=()
        )
    try:
        payload = node_ssh.parse_json(completed.stdout)
    except ValueError:
        return NodeAnswer(
            node=node, reachable=False, error="the node did not answer with JSON", results=()
        )
    if not isinstance(payload, Mapping):
        return NodeAnswer(
            node=node, reachable=False, error="the node's answer is not an object", results=()
        )
    if payload.get("ok") is not True:
        refusal = _text(payload.get("error")) or "the node refused the request"
        if refusal in OLD_NODE_REFUSALS:
            refusal = (
                f"{node} runs an older node package that cannot test "
                f"{OLD_NODE_REFUSALS[refusal]} health checks; upgrade haprion-node there"
            )
        return NodeAnswer(node=node, reachable=True, error=refusal, results=())

    entries = payload.get("results")
    results = []
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, Mapping):
            continue
        host = _text(entry.get("host"))
        port = _count(entry.get("port"))
        if host is None or port is None:
            continue
        results.append(
            Reached(
                host=host,
                port=port,
                ok=entry.get("ok") is True,
                status=_count(entry.get("status")),
                error=_text(entry.get("error")),
                ms=_count(entry.get("ms")),
                certificate=read_certificate(entry.get("certificate")),
                tcp=read_over_tcp(entry.get("tcp")),
            )
        )
    held = payload.get("source_held")
    return NodeAnswer(
        node=node,
        reachable=True,
        error=None,
        results=tuple(results),
        source_held=held if isinstance(held, bool) else None,
    )


def _held_to(answer: NodeAnswer, targets: Sequence[Target]) -> NodeAnswer:
    """The node's answer with the verdicts only the manager knows to give."""

    #
    # A node answers in the order it was asked, so one server asked twice is
    # judged by each question's own target.
    #
    asked = list(targets)
    results = []
    for entry in answer.results:
        target = next((t for t in asked if (t.host, t.port) == (entry.host, entry.port)), None)
        if target is not None:
            asked.remove(target)
            if target.must_resolve and entry.ok and entry.status in UNRESOLVED_RCODES:
                said = f"answered {UNRESOLVED_RCODES[entry.status]}"
                entry = replace(entry, ok=False, error=said)
            tcp = entry.tcp
            if target.must_resolve and tcp and tcp.ok and tcp.status in UNRESOLVED_RCODES:
                said = f"answered {UNRESOLVED_RCODES[tcp.status]}"
                entry = replace(entry, tcp=replace(tcp, ok=False, error=said))
        results.append(entry)
    return replace(answer, results=tuple(results))


def probe(
    nodes: Iterable[Node],
    identity: DeployIdentity,
    targets: Sequence[Target],
    *,
    source: str = "",
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
    ask: object = None,
    authorities: Mapping[str, str] | None = None,
) -> tuple[NodeAnswer, ...]:
    """Every node's answer, in configured order.

    One node failing is not the cluster failing. Both are asked whatever the
    first one said, because "reachable from one node and not the other" is the
    answer somebody is looking for often enough to be worth the second call.
    """

    request = build_request(targets, source=source, timeout_ms=timeout_ms, authorities=authorities)
    caller = ask if ask is not None else ask_node

    def one(node: Node) -> NodeAnswer:
        try:
            completed = caller(node, identity, request)  # type: ignore[operator]
        except subprocess.TimeoutExpired:
            return NodeAnswer(
                node=node.name,
                reachable=False,
                error="the node did not answer in time",
                results=(),
            )
        return _held_to(read_answer(node.name, completed), targets)

    #
    # The nodes at once rather than one after the other: two SSH calls of up
    # to 30 s each in a row met the web's 60 s, and nginx's, exactly (review
    # 2026-09-28). `map` keeps the configured order.
    #
    listed = list(nodes)
    if not listed:
        return ()
    with ThreadPoolExecutor(max_workers=len(listed)) as pool:
        return tuple(pool.map(one, listed))
