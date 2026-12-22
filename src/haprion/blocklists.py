"""Blocklists: address lists fetched from a URL and refused under *Denied* (B496 nr 13, B500).

A blocklist is a list somebody else keeps - CrowdSec's raw IP list, Spamhaus
DROP, FireHOL - fetched by the manager on a schedule and sent to the nodes as a
file beside the configuration, the way certificates are: no configuration
version, an atomic swap through the admin socket. Each list is a group an
object can name under *Denied — groups*, and nowhere else.

This module is what every reader of a list shares: the name rule, the format,
the limits, the exceptions, and the file the nodes load. Fetching is here too,
with the same hardening as the OIDC client: https only, no proxy from the
environment, no redirects, a size and a time limit.

The format is one address or network to a line. Text after `#` or `;` is a
comment, which is how all three lists above annotate theirs (Spamhaus writes
`192.0.2.0/24 ; SBL123`). A line that is a JSON object is read for its `cidr`,
as Spamhaus writes its JSON lists (`drop_v4.json`), and Spamhaus's closing
metadata object is passed over. A line that is not an address is skipped and
counted, so a list that changed its format says so instead of shrinking quietly.

Two more rules keep a list from refusing the senders it was never meant for
(B501). Entries shorter than /8 (IPv4) or /16 (IPv6) are skipped: one broken
line must not close half the address space. Private, loopback, link-local and
carrier-grade networks are always taken out of a list, so an entry that
overlaps them keeps only its public part, however the source wrote it; FireHOL's
`level1` holds private networks on purpose. Both are counted as skipped.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from haprion import address_ranges, http_answer, unseen

#
# A list's name is the group's name under *Denied — groups*, so it must be one
# an object can name: the network file's rule (`config.NAME`) and the object's
# reference rule (`proxy_model.NAME`, 40 characters) at once.
#
NAME = re.compile(r"^[a-z][a-z0-9-]{0,39}$")
DESCRIPTION_MAX = 200
URL_MAX = 2048
USERNAME_MAX = 200
SECRET_MAX = 4096
EXCEPT_MAX = 256  # what the blocklist table's excepts column holds (0119)
MAX_LISTS = 64  # the lists Settings keeps, and `haprion-blocklists apply` takes in one file

#
# B500: a list over either limit is refused, and the last good one stays.
# The entries are what cost memory (90 MB to read 100 000); the bytes only
# guard against a URL that names something else. 8 MiB (B516) holds 100 000
# entries in Spamhaus's JSON (~70 bytes a line) as well as in plain text, so
# the entry limit is the one a list meets, whichever format it uses.
#
MAX_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 100_000
TIMEOUT_SECONDS = 30

#
# The one list of intervals (B619): the form's choices and the refusal's words.
# A test holds the database's constraint to it.
#
FETCH_HOURS = (1, 2, 4, 8, 12, 24)
FETCH_HOURS_RULE = f"Fetch every is {', '.join(str(hours) for hours in FETCH_HOURS[:-1])} or {FETCH_HOURS[-1]} hours"
AUTHORIZATIONS = ("none", "basic", "bearer")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
_MAPPED = ipaddress.IPv6Network("::ffff:0:0/96")

#
# B501: the shortest entry a list may hold, per family, and the networks that
# are never refused whatever a list says: RFC 1918, ULA, loopback, link-local
# and carrier-grade NAT.
#
MIN_PREFIX = {4: 8, 6: 16}
_RESERVED: tuple[Network, ...] = (
    # RFC 1918: 10/8, 172.16/12 and 192.168/16; loopback 127/8; link-local
    # 169.254/16; carrier-grade NAT 100.64/10. Written as octets and a prefix.
    *(
        ipaddress.IPv4Network((bytes(octets), prefix))
        for octets, prefix in (
            ((10, 0, 0, 0), 8),
            ((172, 16, 0, 0), 12),
            ((192, 168, 0, 0), 16),
            ((127, 0, 0, 0), 8),
            ((169, 254, 0, 0), 16),
            ((100, 64, 0, 0), 10),
        )
    ),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
)
_RESERVED_SPANS: dict[int, tuple[tuple[int, int], ...]] = {
    version: tuple(
        sorted(
            (int(net.network_address), int(net.broadcast_address))
            for net in _RESERVED
            if net.version == version
        )
    )
    for version in (4, 6)
}


class BlocklistError(Exception):
    """Why a list could not be fetched or read, as a stable code and a sentence."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Definition:
    """One list as Settings holds it; the secret is kept apart, sealed."""

    name: str
    url: str
    every_hours: int
    authorization: str = "none"
    username: str = ""
    description: str = ""
    excepts: tuple[str, ...] = ()


@dataclass(frozen=True)
class Parsed:
    """A list as read: its networks, collapsed and sorted, and the entries skipped or cut back.

    `skipped` counts the lines that were not addresses, the entries too short
    to keep, and the entries that overlapped a private network.
    """

    networks: tuple[Network, ...]
    skipped: int


@dataclass(frozen=True)
class Excepted:
    """A list once its exceptions are taken out."""

    networks: tuple[Network, ...]
    excepted: int
    unknown_groups: tuple[str, ...]


# - what accepting a held version says -------------------------------------
#
# `haprion-blocklist-refresh --accept` and `haprion-blocklists accept` do one
# task and answer one way (review 26-12-13, GC-03): a name that is no blocklist
# is `USAGE`, a list with no version held is `BLOCKED`, with these sentences.
#


def no_such_blocklist(names: Iterable[str]) -> str:
    return f"no blocklist is called {', '.join(names)}"


def nothing_held_to_accept(name: str) -> str:
    return f"{name} has no version held to accept"


# - the definition --------------------------------------------------------


def checked_name(value: object) -> str:
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(
            "a blocklist's name is lowercase letters, digits and '-', starts with a letter, "
            "and is at most 40 characters"
        )
    return value


def checked_url(value: object) -> str:
    """An absolute https URL with a host and no credentials in it."""

    if not isinstance(value, str) or not value or len(value) > URL_MAX:
        raise ValueError("the URL is missing or too long")
    if any(character.isspace() for character in value):
        raise ValueError("the URL may not hold spaces")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("the URL must start with https:// and name a host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("the URL may not carry a username or password; use Authorization")
    if parsed.fragment:
        raise ValueError("the URL may not have a fragment")
    return value


def checked_except(entries: Iterable[str]) -> tuple[str, ...]:
    """An address, a network or a group's name per entry, each once, in the order written."""

    seen: list[str] = []
    for raw in entries:
        entry = raw.strip()
        if not entry:
            continue
        if NAME.fullmatch(entry):
            value = entry
        else:
            try:
                network = address_ranges.plain_network(entry, strict=True)
            except ValueError as exc:
                raise ValueError(f"{entry} is not an address, a network or a group's name") from exc
            if network.prefixlen == 0:
                raise ValueError(f"{entry} names an entire address family")
            value = str(network)
        if value in seen:
            raise ValueError(f"{entry} is listed twice")
        seen.append(value)
        if len(seen) > EXCEPT_MAX:
            raise ValueError(f"Except holds at most {EXCEPT_MAX} entries")
    return tuple(seen)


def definition(
    *,
    name: object,
    url: object,
    every_hours: object,
    authorization: object = "none",
    username: object = "",
    description: object = "",
    excepts: Sequence[str] = (),
) -> Definition:
    """A definition from untrusted fields, or `ValueError` saying which field is wrong."""

    if (
        not isinstance(every_hours, int)
        or isinstance(every_hours, bool)
        or every_hours not in FETCH_HOURS
    ):
        raise ValueError(FETCH_HOURS_RULE)
    if authorization not in AUTHORIZATIONS:
        raise ValueError("Authorization is None, Basic or Bearer")
    if not isinstance(username, str) or len(username) > USERNAME_MAX or ":" in username:
        raise ValueError("the username is too long or holds ':'")
    if authorization == "basic" and not username:
        raise ValueError("Basic authorization needs a username")
    if authorization != "basic" and username:
        raise ValueError("a username goes with Basic authorization only")
    if not isinstance(description, str) or len(description) > DESCRIPTION_MAX:
        raise ValueError(f"the description is at most {DESCRIPTION_MAX} characters")
    if found := unseen.unprintable(description):
        raise ValueError(f"the description is one line of printable text ({found})")
    return Definition(
        name=checked_name(name),
        url=checked_url(url),
        every_hours=every_hours,
        authorization=str(authorization),
        username=username,
        description=description,
        excepts=checked_except(excepts),
    )


# - the list --------------------------------------------------------------


def _network(text: str) -> Network | None:
    try:
        network = address_ranges.plain_network(text, strict=False)
    except ValueError:
        return None
    if isinstance(network, ipaddress.IPv6Network) and network.subnet_of(_MAPPED):
        mapped = address_ranges.mapped_ipv4(text)
        network = address_ranges.plain_network(mapped, strict=False) if mapped else network
    if network.prefixlen < MIN_PREFIX[network.version]:
        return None
    return network


#
# What a JSON line says (26-11-14): the network it names, or that it is
# Spamhaus's metadata - the record count and copyright closing every list it
# keeps - which is no entry at all.
#
_METADATA = ""


def _json_entry(line: str) -> str | None:
    """The `cidr` of a JSON object line; `_METADATA` for Spamhaus's own; None for anything else."""

    try:
        found = json.loads(line)
    except ValueError:
        return None
    if not isinstance(found, dict):
        return None
    if found.get("type") == "metadata":
        return _METADATA
    cidr = found.get("cidr")
    return cidr if isinstance(cidr, str) and cidr else None


#
# What a list holds when it is not addresses (26-11-17). AS numbers, domain
# names and web addresses are lists too, kept for routers, resolvers and web
# filters; a cluster refuses visitors by their address and can use none of
# them. Such a list says what it is, rather than only that it holds no
# address or is too large. The first lines are read for it: a list with any
# address among them is an address list.
#
SAMPLE_LINES = 1000
KINDS = {"asn": "AS numbers", "domain": "domain names", "url": "web addresses (URLs)"}
_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
_ASN = re.compile(r"^AS\d+$", re.IGNORECASE)
_DOMAIN = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$",
    re.IGNORECASE,
)
_HOSTS_SINKS = ("0.0.0.0", "127.0.0.1", "::", "::1")  # noqa: S104
_ADBLOCK = re.compile(r"^\|\|([^/^$|\s]+)\^")
# A pretty-printed JSON member, `"DomainAddress": "example.com",`.
_MEMBER = re.compile(r'^"[^"]*"\s*:\s*"([^"]*)"')


def _kind(line: str) -> str | None:
    """`address`, one of KINDS, or None for a line that says nothing (a bracket, a number, a date)."""

    if line.startswith("{"):
        try:
            found = json.loads(line.removesuffix(","))
        except ValueError:
            return None
        if not isinstance(found, dict):
            return None
        if "asn" in found:
            return "asn"
        values = [value for value in found.values() if isinstance(value, str)]
    else:
        member = _MEMBER.match(line)
        values = [member.group(1)] if member else [re.split(r"[\s#;]", line, maxsplit=1)[0]]
        #
        # A hosts file puts a sink address before the name (`0.0.0.0 name`) and
        # an adblock filter wraps it (`||name^`): domain lists, whatever the
        # first word looks like. `127.0.0.1 localhost` says nothing.
        #
        words = line.split()
        if len(words) > 1 and words[0] in _HOSTS_SINKS and not words[1].startswith("#"):
            return "domain" if _DOMAIN.fullmatch(words[1]) else None
        adblock = _ADBLOCK.match(line)
        if adblock:
            return "domain" if _DOMAIN.fullmatch(adblock.group(1)) else None
    for value in values:
        if _network(value) is not None:
            return "address"
        if _URL.match(value):
            return "url"
        if _ASN.fullmatch(value):
            return "asn"
        if _DOMAIN.fullmatch(value):
            return "domain"
    return None


def _holds(text: str) -> str | None:
    """What a list's first lines are when they are no addresses: one of KINDS, or None."""

    kinds: Counter[str] = Counter()
    for line in text.splitlines()[:SAMPLE_LINES]:
        stripped = line.strip()
        if not stripped or stripped[0] in "#;[]}":
            continue
        kind = _kind(stripped)
        if kind == "address":
            return None
        if kind is not None:
            kinds[kind] += 1
    return kinds.most_common(1)[0][0] if kinds else None


def _too_large(body: bytes) -> BlocklistError:
    """The refusal of a list over MAX_BYTES, saying what its start holds when that is not addresses."""

    kind = _holds(body[:MAX_BYTES].decode("utf-8-sig", errors="replace"))
    held = f", and holds {KINDS[kind]}, not addresses" if kind else ""
    return BlocklistError("too_large", f"the list is over {MAX_BYTES // (1024 * 1024)} MiB{held}")


def _public(version: int, first: int, last: int) -> tuple[list[tuple[int, int]], bool]:
    """The part of a range outside the reserved networks, and whether any of it was cut."""

    pieces = [(first, last)]
    cut = False
    for low, high in _RESERVED_SPANS[version]:
        if low > last or high < first:
            continue
        cut = True
        next_pieces: list[tuple[int, int]] = []
        for start, end in pieces:
            if high < start or low > end:
                next_pieces.append((start, end))
                continue
            if start < low:
                next_pieces.append((start, low - 1))
            if end > high:
                next_pieces.append((high + 1, end))
        pieces = next_pieces
    return pieces, cut


#
# How far a new version may reach past the last good one before it is held
# for someone to accept (review 26-12-12, A3). A source can keep its format
# and change what it says - a mistake upstream, a list taken over - and the
# refresh sends it to every cluster at once. Measured on Spamhaus DROP, 79
# versions 2025-01 to 2026-11: 14.48 to 15.79 million IPv4 addresses, the
# largest step +2.2 %. A version that covers more than twice as much, and at
# least REACH_FLOOR more, is held; the floor keeps a list of a few addresses
# free to double. IPv6 is counted in /64 networks, the size one site is
# given, so a single IPv6 entry does not drown what happens to the IPv4 ones.
#
REACH_FACTOR = 2
REACH_FLOOR = 65_536


def reach(networks: Iterable[Network]) -> tuple[int, int]:
    """How much the networks cover: IPv4 addresses, and IPv6 /64 networks (a longer prefix counts as one)."""

    four = six = 0
    for network in networks:
        if network.version == 4:
            four += network.num_addresses
        else:
            six += 1 << max(0, 64 - network.prefixlen)
    return four, six


def grew_too_far(kept: Iterable[Network], fetched: Iterable[Network]) -> str:
    """What grew past `REACH_FACTOR` and `REACH_FLOOR`, in words; empty where nothing did."""

    for (before, after), unit in zip(
        zip(reach(kept), reach(fetched), strict=True),
        ("IPv4 addresses", "IPv6 /64 networks"),
        strict=True,
    ):
        if after > before * REACH_FACTOR and after - before > REACH_FLOOR:
            return f"{unit} grew from {before:,} to {after:,}".replace(",", " ")
    return ""


def parse(body: bytes) -> Parsed:
    """The networks in a fetched list, or `BlocklistError` when it is not one worth keeping.

    A list with no address in it is refused: an empty answer is far likelier a
    broken source than a world with nobody to block, and keeping it would
    unblock everyone the last good list held.
    """

    if len(body) > MAX_BYTES:
        raise _too_large(body)
    text = body.decode("utf-8-sig", errors="replace")
    #
    # Kept as ranges, not as the network objects read: an object per entry
    # held for the whole list is most of what reading one cost.
    #
    ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    read = 0
    skipped = 0
    for line in text.splitlines():
        stripped = line.strip()
        if stripped in ("[", "]"):
            # The brackets of a JSON array written one object to a line.
            continue
        if stripped.startswith("{"):
            # An array's objects end in a comma but for the last one.
            found = _json_entry(stripped.removesuffix(","))
            if found == _METADATA:
                continue
            if found is None:
                skipped += 1
                continue
            entry = found
        else:
            entry = re.split(r"[#;]", line, maxsplit=1)[0].strip()
            if not entry:
                continue
        network = _network(entry)
        if network is None:
            skipped += 1
            continue
        pieces, cut = _public(network.version, *_span(network))
        if cut:
            skipped += 1
        ranges[network.version].extend(pieces)
        read += 1
        if read > MAX_ENTRIES:
            raise BlocklistError(
                "too_many", f"the list holds more than {MAX_ENTRIES:,} addresses".replace(",", " ")
            )
    if not read:
        kind = _holds(text)
        held = f"{KINDS[kind]}, not addresses" if kind else "no address"
        raise BlocklistError("empty", f"the list holds {held}")
    if not (ranges[4] or ranges[6]):
        raise BlocklistError("empty", "the list holds no public address")
    return Parsed(networks=_merged(ranges), skipped=skipped)


def _span(network: Network) -> tuple[int, int]:
    """The first and last address of a network, as integers.

    From the prefix length rather than `broadcast_address`, which is cached on
    the network object and would keep an address object per entry alive.
    """

    first = int(network.network_address)
    return first, first + (1 << (network.max_prefixlen - network.prefixlen)) - 1


def _merged(ranges: Mapping[int, list[tuple[int, int]]]) -> tuple[Network, ...]:
    """The fewest networks covering the ranges, IPv4 first, each family in address order.

    What `ipaddress.collapse_addresses` answers, worked out on integers: it
    made an address object for every entry, and 100 000 entries took 160 MB
    (26-11-11). Overlapping and touching ranges merge; each merged range is
    then cut into the networks that cover exactly it.
    """

    found: list[Network] = []
    for version, kind in ((4, ipaddress.IPv4Address), (6, ipaddress.IPv6Address)):
        merged: list[list[int]] = []
        for first, last in sorted(ranges.get(version, ())):
            if merged and first <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], last)
            else:
                merged.append([first, last])
        for first, last in merged:
            found.extend(ipaddress.summarize_address_range(kind(first), kind(last)))
    return tuple(found)


def _collapsed(networks: Iterable[Network]) -> tuple[Network, ...]:
    ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    for network in networks:
        ranges[network.version].append(_span(network))
    return _merged(ranges)


def except_networks(
    excepts: Sequence[str], groups: Mapping[str, Sequence[str]]
) -> tuple[tuple[Network, ...], tuple[str, ...]]:
    """The networks an exception list stands for in one cluster, and the groups it does not define."""

    networks: list[Network] = []
    unknown: list[str] = []
    for entry in excepts:
        if NAME.fullmatch(entry):
            members = groups.get(entry)
            if members is None:
                unknown.append(entry)
                continue
            networks.extend(address_ranges.plain_network(m, strict=False) for m in members)
        else:
            networks.append(address_ranges.plain_network(entry, strict=False))
    return _collapsed(networks), tuple(unknown)


def _outs(taken: Sequence[Network]) -> list[tuple[int, int, int, Network]]:
    return [(out.version, *_span(out), out) for out in taken]


def _hits(
    version: int, first: int, last: int, outs: Sequence[tuple[int, int, int, Network]]
) -> list[Network]:
    """The exceptions a range overlaps, compared as integers: `overlaps` caches
    an address object on every network it is asked about, which is the memory
    `_merged` saved."""

    return [
        out for kind, low, high, out in outs if kind == version and low <= last and first <= high
    ]


def excepted(
    networks: Sequence[Network], excepts: Sequence[str], groups: Mapping[str, Sequence[str]]
) -> tuple[int, tuple[str, ...]]:
    """What `subtract` counts, without making the list: the entries an exception
    takes out or cuts into, and the groups the cluster does not define."""

    taken, unknown = except_networks(excepts, groups)
    outs = _outs(taken)
    count = sum(1 for network in networks if _hits(network.version, *_span(network), outs))
    return count, unknown


def subtract(
    networks: Sequence[Network], excepts: Sequence[str], groups: Mapping[str, Sequence[str]]
) -> Excepted:
    """The list without its exceptions; a network an exception sits inside is split around it.

    `excepted` counts the list's entries an exception took out or cut into.
    """

    taken, unknown = except_networks(excepts, groups)
    outs = _outs(taken)
    ranges: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
    excepted = 0
    for network in networks:
        first, last = _span(network)
        hits = _hits(network.version, first, last, outs)
        if not hits:
            ranges[network.version].append((first, last))
            continue
        excepted += 1
        pieces: list[Network] = [network]
        for out in hits:
            next_pieces: list[Network] = []
            for piece in pieces:
                if not piece.overlaps(out):
                    next_pieces.append(piece)
                elif not piece.subnet_of(out):  # type: ignore[arg-type]
                    next_pieces.extend(piece.address_exclude(out))  # type: ignore[arg-type]
            pieces = next_pieces
        for piece in pieces:
            ranges[piece.version].append(_span(piece))
    return Excepted(networks=_merged(ranges), excepted=excepted, unknown_groups=unknown)


def render(networks: Sequence[Network]) -> bytes:
    """The file a node loads with `acl … -f`: one network to a line, a single address bare."""

    lines = [
        str(network.network_address) if network.prefixlen == network.max_prefixlen else str(network)
        for network in networks
    ]
    return ("\n".join(lines) + "\n").encode("ascii") if lines else b""


def contains(networks: Sequence[Network], address: str) -> Network | None:
    """The network in the list that holds `address`, or None."""

    wanted = address_ranges.plain_address(address)
    for network in networks:
        if wanted in network:
            return network
    return None


# - fetching --------------------------------------------------------------


def _headers(item: Definition, secret: str) -> dict[str, str]:
    headers = {"Accept": "text/plain, */*"}
    if item.authorization == "basic":
        token = base64.b64encode(f"{item.username}:{secret}".encode()).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    elif item.authorization == "bearer":
        headers["Authorization"] = f"Bearer {secret}"
    return headers


def _bounded(deadline: float, timeout: float) -> type[ssl.SSLSocket]:
    """A TLS socket class whose every read, write and handshake step ends by `deadline`.

    A socket's timeout bounds one call, and a server that sends the status line
    and a header a byte at a time never lets one run out (review 2026-11-13,
    BL03). The context makes its sockets of this class, so the whole exchange
    from the handshake to the last byte has the one limit.
    """

    def arm(sock: ssl.SSLSocket) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("the answer took longer than it may")
        sock.settimeout(min(left, timeout))

    class Bounded(ssl.SSLSocket):
        def do_handshake(self, *args: Any, **kwargs: Any) -> None:
            arm(self)
            super().do_handshake(*args, **kwargs)

        def recv(self, *args: Any, **kwargs: Any) -> bytes:
            arm(self)
            return super().recv(*args, **kwargs)

        def recv_into(self, *args: Any, **kwargs: Any) -> int:
            arm(self)
            return super().recv_into(*args, **kwargs)

        def send(self, *args: Any, **kwargs: Any) -> int:
            arm(self)
            return super().send(*args, **kwargs)

        def sendall(self, *args: Any, **kwargs: Any) -> None:
            arm(self)
            super().sendall(*args, **kwargs)

    return Bounded


def fetch(
    item: Definition,
    secret: str = "",
    *,
    timeout: float = TIMEOUT_SECONDS,
    context: ssl.SSLContext | None = None,
) -> bytes:
    """The list's body, or `BlocklistError`: https with the system's CAs, nothing followed or proxied."""

    if item.authorization != "none" and not secret:
        raise BlocklistError("no_secret", "the list's password or token is not set")
    if any(character in secret for character in "\r\n") or len(secret) > SECRET_MAX:
        raise BlocklistError("no_secret", "the list's password or token cannot be sent")
    url = checked_url(item.url)
    deadline = time.monotonic() + timeout
    context = context or ssl.create_default_context()
    context.sslsocket_class = _bounded(deadline, timeout)
    opener = http_answer.opener(context)
    request = urllib.request.Request(url, headers=_headers(item, secret))  # noqa: S310 - https only
    host = urllib.parse.urlsplit(url).hostname
    try:
        with opener.open(request, timeout=timeout) as response:
            body = http_answer.read_body(response, MAX_BYTES, deadline=deadline)
    except urllib.error.HTTPError as exc:
        with exc:
            if 300 <= exc.code < 400:
                raise BlocklistError(
                    "redirected", f"{host} answered with a redirect, which is not followed"
                ) from exc
            raise BlocklistError("refused", f"{host} answered {exc.code}") from exc
    except ssl.SSLError as exc:
        raise BlocklistError("tls", f"{host}: TLS failed: {exc.reason or exc}") from exc
    except TimeoutError as exc:
        raise BlocklistError("unreachable", f"{host} took longer than {timeout:g} s") from exc
    except http_answer.BROKEN as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            raise BlocklistError("unreachable", f"{host} took longer than {timeout:g} s") from exc
        if isinstance(reason, ssl.SSLError):
            raise BlocklistError("tls", f"{host}: TLS failed: {reason.reason or reason}") from exc
        text = reason if isinstance(reason, str) else http_answer.said(reason)
        raise BlocklistError("unreachable", f"{host} could not be reached: {text}") from exc
    if len(body) > MAX_BYTES:
        raise _too_large(body)
    return body
