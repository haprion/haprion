"""An address that came in a request, as a page of this application or as nothing (B642).

The panel's view leads from one place to another and back: from a proxy to its
log and back to the proxy, to a review and back to where it was asked for, and
to the same page in the other view. Where to is then said in the request, so it
may be anything at all. It is matched against the pages there are and written
anew from its parts, and never leads out of the application.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.routing import APIRoute

#
# A log's whole filter fits, and the way back it carries itself.
#
LONGEST = 8192
#
# Answers in HTML that are no pages of their own: a part another page asks
# for, and the sign-in, which nothing leads back to.
#
NO_PAGE = frozenset({"/login", "/logs/warning"})


def _routes(routes: Iterable[Any]) -> Iterator[APIRoute]:
    for route in routes:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from _routes(inner.routes)
        elif isinstance(route, APIRoute):
            yield route


def pages(routes: Iterable[Any]) -> tuple[APIRoute, ...]:
    """Every address a reader can be led to; the application keeps them (`app.state.own_pages`)."""

    return tuple(
        route
        for route in _routes(routes)
        if "GET" in (route.methods or ())
        and route.response_class is HTMLResponse
        and route.path not in NO_PAGE
    )


def own_page(request: Request, address: str) -> str | None:
    """The page `address` says, or None for anything that is not one of this application's."""

    if not address.startswith("/") or address.startswith("//") or len(address) > LONGEST:
        return None
    #
    # A browser reads a backslash as a slash and drops a control character, so
    # an address with either is not the one it was read as here.
    #
    if "\\" in address or not address.isprintable():
        return None
    try:
        parts = urlsplit(address)
    except ValueError:
        return None
    path = unquote(parts.path)
    if parts.scheme or parts.netloc or "//" in path or "\\" in path or not path.isprintable():
        return None
    if not any(route.path_regex.match(path) for route in request.app.state.own_pages):
        return None
    rest = quote(path.removeprefix("/"), safe="/:@")
    if parts.query:
        rest += "?" + quote(parts.query, safe="=&%+/:@,;!$'()*?~-._")
    if parts.fragment:
        rest += "#" + quote(parts.fragment, safe="%-._~")
    #
    # Its first character is written here and not taken from the request, and
    # what follows is no second slash: a redirect to it stays with this host.
    #
    return "/" + rest
