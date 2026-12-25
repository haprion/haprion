"""Servers that are the proxy's own listener (26-12-25).

A pool given the service's public address instead of the application's sends
every request back to HAProxy: the same VIP, the same port, the same proxy. The
address answers and a tcp check passes, so nothing else says what is wrong.

Said as a warning, in the editor, the publish and `haprion-objects apply`, and
never a refusal: the manager reads a name with its own resolver, which is not
the nodes'. Only the listener itself counts - another port of the VIP is
another service, and a proxy may well be chained to one.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from haprion import address_ranges
from haprion.config import Vip
from haprion.proxy_model import Proxy, Server

HTTP_PORTS = {"http": 80, "https": 443}
#
# Per server name, what each node reported it sends to (B635).
#
type NodeAddresses = Mapping[str, Mapping[str, str]]


def ports(proxy: Proxy) -> frozenset[int]:
    """The TCP ports the proxy answers on; none for dns and syslog.

    Port 80 is an https proxy's too when it redirects http: a request sent
    there comes back as a redirect to the address it was made for.
    """

    listen = proxy.listen
    if listen.protocol == "tcp":
        return frozenset() if listen.port is None else frozenset({listen.port})
    port = HTTP_PORTS.get(listen.protocol)
    if port is None:
        return frozenset()
    return frozenset({port, HTTP_PORTS["http"]} if listen.redirect_http else {port})


def _servers(proxy: Proxy) -> list[Server]:
    """The servers on one of the proxy's own ports, once each, in their order."""

    own = ports(proxy)
    found: dict[tuple[str, int], Server] = {}
    for backend in proxy.backends.values():
        for server in backend.servers:
            if server.port in own:
                found.setdefault((server.host, server.port), server)
    return list(found.values())


def _plain(host: str) -> str | None:
    try:
        return str(address_ranges.plain_address(host.strip("[]")))
    except ValueError:
        return None


def names(proxies: Iterable[Proxy]) -> list[str]:
    """The names worth looking up: a server on another port is never the listener."""

    return list(
        dict.fromkeys(
            server.host
            for proxy in proxies
            for server in _servers(proxy)
            if _plain(server.host) is None
        )
    )


def warnings(
    proxy: Proxy,
    vips: Mapping[str, Vip],
    default_vip: str,
    addresses: Mapping[str, str | None],
    nodes: NodeAddresses | None = None,
) -> list[str]:
    """One sentence per server that is the proxy's own listener.

    `addresses` is what the manager's resolver gave each name. `nodes` is what
    the nodes sent to when they were last read; a name only some of them point
    back is said for those.
    """

    vip = vips.get(proxy.listen.vip or default_vip)
    own = None if vip is None else _plain(vip.address)
    if own is None:
        return []
    said: list[str] = []
    for server in _servers(proxy):
        literal = _plain(server.host)
        found = literal or _plain(addresses.get(server.host) or "")
        where = ""
        if found != own:
            if literal is not None:
                continue
            back = sorted(
                node
                for node, address in (nodes or {}).get(server.host, {}).items()
                if _plain(address) == own
            )
            if not back:
                continue
            where = f" on {', '.join(back)}"
        written = f"{server.host}:{server.port}"
        points = "is" if literal is not None else f"points{where} to {own},"
        said.append(
            f"The server {written} {points} this proxy's own address, so its traffic comes back "
            "to the proxy instead of reaching a server"
        )
    return said
