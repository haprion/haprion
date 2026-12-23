"""The keywords that open a section in HAProxy's configuration, one list for every reader.

HAProxy does not read indentation: a line that starts with one of these opens
a section wherever it stands. From configuration.txt chapters 3-12 and the
binary's own strings, for every branch the product runs on: 3.4, and 3.5 with
`http-hardening` and `loggers`. A keyword a branch does not have opens nothing
there, since that HAProxy refuses the line.
"""

from __future__ import annotations

SECTIONS = frozenset(
    {
        "acme",
        "backend",
        "cache",
        "crt-store",
        "defaults",
        "fcgi-app",
        "frontend",
        "global",
        "healthcheck",
        "http-errors",
        "http-hardening",
        "listen",
        "log-forward",
        "log-profile",
        "loggers",
        "mailers",
        "peers",
        "program",
        "resolvers",
        "ring",
        "traces",
        "userlist",
    }
)
