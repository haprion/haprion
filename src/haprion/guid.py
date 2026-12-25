"""The stable name every generated object carries.

HAProxy 3.4 can keep statistics counters in shared memory, and after a reload
the new process re-attaches counters to objects by GUID and type. An object
without a GUID does not take part: its counters start from zero. Since every
deploy is a reload, that would make an ordinary configuration change look like
a traffic outage in the interface, and make before-and-after impossible to
compare at exactly the moment somebody wants to.

So every frontend, listener, backend and server the generator writes gets a
GUID, derived from what the object *is* rather than from where it happened to
land in a file. The same object keeps the same GUID across publications, and
reordering a list of servers moves no counters.

Backends went without one from 2026-10-09 to 2026-12-04. On 3.4.0-3.4.7 a
backend's own counters - the `BACKEND` row - do not carry over: each reload
attaches the backend to the other of two slots in the file, so the row shows
the figures of the process before last (10, 0, 12, 1, 13, 2 over five reloads,
measured on 3.4.6 on this machine and on a node; haproxy/haproxy#3527, fixed
in 3.4.8). `backend_guid` kept its value meanwhile, so the line came back
without changing anything else. A deploy warns about a node below 3.4.8
(`haproxy_versions.FLOOR`), and the interface leaves its pools' own counters
out just after a reload there (B548).

What HAProxy accepts, read from the 3.4.4 documentation on this machine rather
than from memory: at most 127 characters, alphanumerics plus `.`, `:`, `-` and
`_`, case-sensitive, and unique across every object type in the whole
configuration. Listeners are the exception in form - a bind line takes
`guid-prefix` and HAProxy appends `-<index>` per listener itself - so a prefix
has to leave room for that suffix.

The derivation is versioned on purpose. Changing it is cheap today and
expensive once `shm-stats-file` is enabled, because every object whose GUID
changes has its counters reset once. A version constant makes that an explicit
decision with a name, instead of a refactor nobody noticed.
"""

from __future__ import annotations

import hashlib
import re

from haprion.proxy_model import Proxy, Server

#
# The character set HAProxy documents for a GUID. Ours are a strict subset -
# lowercase names and hex digests - but the check exists so that a future
# widening of the model cannot quietly generate a name HAProxy refuses at
# startup, which would be a failed validation rather than a readable error.
#
GUID = re.compile(r"^[A-Za-z0-9.:_-]{1,127}$")

MAX_GUID = 127

#
# How many listeners one bind line could plausibly hold, reserved out of the
# prefix budget. HAProxy appends `-<index>` to a `guid-prefix`, and a prefix
# that only just fits would produce a listener GUID that does not.
#
LISTENER_SUFFIX_BUDGET = len("-999")

#
# The identity of the derivation itself, mixed into every digest. Bump it only
# as a decision somebody wrote down: every GUID changes, every golden file is
# rewritten, and with shared-memory stats enabled every counter resets once.
#
SCHEME = "haproxy-mgmt/guid/v1"

#
# Kept in the visible part of the GUID as well as in the digest. In the digest
# it is what keeps a backend and its frontend apart even when nothing else
# distinguishes them; in the visible part it is what lets a human reading
# `show stat` see what kind of object a counter belongs to.
#
FRONTEND = "fe"
LISTENER = "li"
BACKEND = "be"
#
# The identity space a redirect route's derived name is hashed in. Its own,
# so a name here can never collide with a backend GUID.
#
REDIRECT = "redirect"
SERVER = "srv"
#
# The identity space of the session cookie's values: a server's own, so that
# what a visitor holds is not the name of a statistics object.
#
COOKIE = "cookie"

#
# 64 bits of digest. The whole configuration is a few hundred objects, so this
# is far past the point where a collision is a real risk, and it keeps the GUID
# short enough to read in a terminal next to the object's own name.
#
DIGEST_LENGTH = 16


def _digest(kind: str, *identity: str) -> str:
    """The stable part, hashed from the object's identity.

    The parts are joined with a newline, which none of them can contain: proxy
    and backend names are a restricted character set, and a host or port that
    reached this point has been through the model. Without a separator that
    cannot appear inside a part, two different objects could produce the same
    joined string.
    """

    material = "\n".join((SCHEME, kind, *identity)).encode("utf-8")
    return hashlib.sha256(material).hexdigest()[:DIGEST_LENGTH]


def _guid(kind: str, proxy: str, *identity: str) -> str:
    return f"{kind}:{proxy}.{_digest(kind, proxy, *identity)}"


def frontend_guid(proxy: str) -> str:
    """The frontend that serves one proxy object."""

    return _guid(FRONTEND, proxy)


def listener_guid_prefix(proxy: str) -> str:
    """The bind line's prefix, which HAProxy turns into one GUID per listener.

    Returned as a prefix rather than as a GUID because that is the keyword:
    `guid-prefix` on the bind line, and HAProxy appends `-0`, `-1` and so on.
    The generated value therefore has to stay short enough that the suffix
    still fits, which `guid_prefix_is_usable` verifies for the widest index this reserves
    room for.
    """

    return _guid(LISTENER, proxy)


def redirect_name(path: str, match: str, location: str) -> str:
    """Eight hex characters derived from a redirect route.

    Until 2026-10-05 this was the whole of the name - `redirect-eee20480` -
    which kept counters stable and told an operator reading Grafana nothing.
    It is now the fallback `redirect_suffixes` uses when the readable name
    cannot be had, and what the interface recognises older history by.
    """

    return _digest(REDIRECT, path, match, location)[:8]


#
# What a generated redirect backend is called, before the part taken from its
# path. Named rather than numbered so that reading `show stat` says what the
# section is.
#
REDIRECT_PREFIX = "redirect"

#
# What a path keeps in a backend name: lowercase letters and digits, every
# other run of characters one hyphen. Bounded so that a long path falls back to
# the digest rather than to a name HAProxy or a reader has to scroll.
#
REDIRECT_WORDS = re.compile(r"[^a-z0-9]+")
MAX_REDIRECT_SUFFIX = 48


def redirect_suffixes(proxy: Proxy) -> dict[tuple[str, str], str]:
    """The backend name each of an object's redirect routes becomes, by path and match.

    Named from the route's path, which with its match is what tells the routes
    apart (the model refuses the same pair twice): `/` is `redirect`, `/old/app`
    is `redirect-old-app`, an exact match adds `-exact`. The target is not part
    of it, so pointing a redirect somewhere else keeps its name and counters,
    and neither does the route's position.

    A name two routes would share once reduced to letters and digits, one a
    pool of the object already carries, or one too long, is given the digest
    instead (`redirect-eee20480`) - only for those routes, so the rest keep the
    readable form.
    """

    redirects = [
        (route.path, route.match, route.redirect.location)
        for route in proxy.routes
        if route.redirect is not None
    ]
    wanted: dict[tuple[str, str], str] = {}
    for path, match, _location in redirects:
        words = REDIRECT_WORDS.sub("-", path.lower()).strip("-")
        parts = [
            REDIRECT_PREFIX,
            *([words] if words else []),
            *(["exact"] if match == "exact" else []),
        ]
        wanted[(path, match)] = "-".join(parts)
    names = list(wanted.values())
    found: dict[tuple[str, str], str] = {}
    for path, match, location in redirects:
        name = wanted[(path, match)]
        if names.count(name) > 1 or name in proxy.backends or len(name) > MAX_REDIRECT_SUFFIX:
            name = f"{REDIRECT_PREFIX}-{redirect_name(path, match, location)}"
        found[(path, match)] = name
    return found


def backend_guid(proxy: str, backend: str) -> str:
    """A backend's GUID: a pool, a redirect route, or a section the advanced config adds."""

    return _guid(BACKEND, proxy, backend)


def server_guid(proxy: str, backend: str, server: Server) -> str:
    """One pool member, identified by where it points.

    Address and port rather than position in the list. Reordering the servers
    in the object then moves no counters, and changing a server's address
    correctly starts a new set: it is a different machine, and carrying the old
    machine's traffic history onto it would be a lie in a graph.
    """

    return _guid(SERVER, proxy, backend, server.host, str(server.port))


def server_cookie(proxy: str, backend: str, server: Server) -> str:
    """What the session cookie holds for one pool member: the server, not its row.

    It was the row's name (`s1`, `s2`) until 26-12-25, so moving a server in the
    list, or taking out one above it, sent the visitors bound to it to another
    server, where they were not signed in. From the same identity as the GUID,
    so every node writes the same value and none depends on what a name
    resolves to there. A digest, so a visitor is not told the server's address.
    """

    return _digest(COOKIE, proxy, backend, server.host, str(server.port))


def guid_is_usable(value: str) -> bool:
    """Whether HAProxy would accept this as a GUID at all."""

    return bool(GUID.fullmatch(value))


def guid_prefix_is_usable(value: str) -> bool:
    """Whether a bind line's prefix still fits once HAProxy adds its suffix."""

    return guid_is_usable(value) and len(value) + LISTENER_SUFFIX_BUDGET <= MAX_GUID


def guids_for(proxy: Proxy) -> dict[str, str]:
    """Every GUID one proxy object contributes, keyed by what it names.

    The key is the object's place in the model - `frontend`, `listen`,
    `backend:web`, `server:web:198.51.100.10:8080` - and exists so that the
    generator and its tests can talk about "the GUID of this thing" without
    rebuilding the identity by hand in two places. The mapping is also what
    makes uniqueness testable: a duplicate GUID inside one object would collapse
    to fewer values than there are keys.
    """

    guids = {
        "frontend": frontend_guid(proxy.name),
        "listen": listener_guid_prefix(proxy.name),
    }
    for name, backend in proxy.backends.items():
        guids[f"backend:{name}"] = backend_guid(proxy.name, name)
        for server in backend.servers:
            guids[f"server:{name}:{server.host}:{server.port}"] = server_guid(
                proxy.name, name, server
            )
    return guids
