"""Reading an HTTP answer the way the engine's clients all do.

The OIDC client and the NDES fetch ask a server outside the manager. Two rules
hold for both, and live here once:

- A redirect is an answer, not an instruction: it is refused, not followed.
- A broken answer is no answer. A status line that is not one, or a body cut
  short, is an `http.client.HTTPException`, not an `OSError` (review
  2026-10-29, C01), and a bounded read returns what came before the
  connection closed as if it were all - so the body is read to its end.

The blocklist fetch and the virtual patches' ask others, through `get`; all of
them go through `opener`.
"""

from __future__ import annotations

import http.client
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from haprion import __version__

#
# What a request or a read raises when the server did not answer whole.
#
BROKEN = (OSError, http.client.HTTPException)
CHUNK = 16 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, not an instruction: it is refused, not followed."""

    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


#
# Who is asking (26-11-17). urllib's own `Python-urllib/3.x` is refused by
# some servers - lists.blocklist.de answers it 403 and any other name 200 - so
# the engine's clients name themselves, as the update check does.
#
USER_AGENT = f"haprion/{__version__}"


def opener(context: ssl.SSLContext) -> urllib.request.OpenerDirector:
    """The engine's clients' opener: `context`'s TLS, no proxy from the environment, no redirect, our name.

    An empty ProxyHandler, so an https_proxy in the environment cannot route
    the answers through somewhere else.
    """

    built = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirect(),
    )
    built.addheaders = [("User-Agent", USER_AGENT)]
    return built


def read_body(stream: Any, limit: int, *, deadline: float | None = None) -> bytes:
    """The body to its end, or `limit + 1` bytes when it is longer.

    `http.client.IncompleteRead` when the connection closed before the length
    the answer gave. With a `deadline` (`time.monotonic()`), `TimeoutError`
    once it has passed: a socket's timeout bounds one read, and a server that
    sends a byte at a time never lets one run out. Each read is then at most
    one from the socket (`read1`), so the deadline is looked at between them.
    """

    chunks: list[bytes] = []
    size = 0
    read = stream.read if deadline is None else stream.read1
    while size <= limit:
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("the answer took longer than it may")
        chunk: bytes = read(min(CHUNK, limit + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    remaining = getattr(stream, "length", None)
    if size <= limit and isinstance(remaining, int) and remaining > 0:
        raise http.client.IncompleteRead(b"".join(chunks), remaining)
    return b"".join(chunks)


def said(error: BaseException) -> str:
    """An exception's own words, or its name when it has none."""

    return str(error) or type(error).__name__


class NotAnsweredError(Exception):
    """Why `get` has no answer: a stable code, and words that name the host."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class Answer:
    """What the server sent. `unchanged` is its 304 to the `etag` the caller has."""

    body: bytes
    etag: str = ""
    unchanged: bool = False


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


def get(
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    limit: int,
    timeout: float,
    context: ssl.SSLContext | None = None,
    etag: str = "",
) -> Answer:
    """The body at an https URL, or `limit + 1` bytes when it is longer; `NotAnsweredError` otherwise.

    With the system's CAs, nothing followed or proxied, and the one time limit
    for the whole exchange.
    """

    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("only https is fetched")
    deadline = time.monotonic() + timeout
    context = context or ssl.create_default_context()
    context.sslsocket_class = _bounded(deadline, timeout)
    asked = dict(headers or {})
    if etag:
        asked["If-None-Match"] = etag
    request = urllib.request.Request(url, headers=asked)  # noqa: S310 - https only, above
    host = urllib.parse.urlsplit(url).hostname
    try:
        with opener(context).open(request, timeout=timeout) as response:
            body = read_body(response, limit, deadline=deadline)
            return Answer(body, etag=response.headers.get("ETag") or "")
    except urllib.error.HTTPError as exc:
        with exc:
            if exc.code == 304 and etag:
                return Answer(b"", etag=etag, unchanged=True)
            if 300 <= exc.code < 400 and exc.code != 304:
                raise NotAnsweredError(
                    "redirected", f"{host} answered with a redirect, which is not followed"
                ) from exc
            raise NotAnsweredError("refused", f"{host} answered {exc.code}") from exc
    except ssl.SSLError as exc:
        raise NotAnsweredError("tls", f"{host}: TLS failed: {exc.reason or exc}") from exc
    except TimeoutError as exc:
        raise NotAnsweredError("unreachable", f"{host} took longer than {timeout:g} s") from exc
    except BROKEN as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            raise NotAnsweredError("unreachable", f"{host} took longer than {timeout:g} s") from exc
        if isinstance(reason, ssl.SSLError):
            raise NotAnsweredError("tls", f"{host}: TLS failed: {reason.reason or reason}") from exc
        text = reason if isinstance(reason, str) else said(reason)
        raise NotAnsweredError("unreachable", f"{host} could not be reached: {text}") from exc
