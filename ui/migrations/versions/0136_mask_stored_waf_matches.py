"""Mask the secret values WAF matches stored before the collector masked them (review 26-12-13, GC-02).

The collector masks a value by what the rule set matched it in
(`traffic_collector._waf_data`): a header or cookie that carries a credential,
an argument named for one, and - since GC-01 - the value after a secret name in
any part of the request that is text. A row stored before that holds the
requester's text as it was sent, and keeps it until the retention drops it, on
the WAF page, in the API and in *Allow...*. This applies the same rule to those
rows, in `waf_match` (one partition a day) and `waf_finding_path`, which holds
the last value seen per hour.

The rule is carried here and not imported: a migration is frozen, and the
collector's rule will change. `test_waf_masking_rule` holds the two equal on the
same cases, so a change to the collector's that this does not follow fails there.

It rewrites only rows the rule changes. A row is looked at when its field or its
text contains a word a secret name is made of (`HINT`, which the same test holds
to cover every case the rule changes), keyset-paged on the primary key, so a row
without one is read once by the filter and not fetched. Every page is its own
transaction (`autocommit_block`): the rows it locks are released at once, and
the collector's inserts, which count into `waf_finding_path`, wait for a page at
most. A run that stopped is run again: a masked row is passed over, and nothing
runs before the block (`test_migration_locks`).

Revision ID: 0136
Revises: 0135
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Iterator, Sequence

from alembic import op
from sqlalchemy import text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import ProgrammingError

revision = "0136"
down_revision = "0135"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it replaces stored text with (masked) and changes no schema or grant; 1.3.8 shows a "
    "masked value as it shows any other"
)

MAX_MATCHED = 1024
PAGE = 500
UNDEFINED_TABLE = "42P01"
# A row the rule can change has one of these in its field or its text (a superset of the rule).
HINT = "pass|pwd|token|secret|api|%|cookie|authorization"

WAF_MASKED = "(masked)"
WAF_SECRET_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie"})
#
# `pwd` and `pass` count as a whole name only: `user_pass` and `pass` do, `passage` does not.
#
WAF_SECRET_NAME = re.compile(
    r"passw(or)?d|passphrase|token|secret|api[-_]?key|(?:^|[^A-Za-z0-9])(?:pwd|pass)(?:$|[^A-Za-z0-9])",
    re.IGNORECASE,
)
# A `%XX` is part of a name unless it spells a delimiter (& ; = ? / # space quotes), once or
# twice encoded: `pass%77ord=` names `password`, `a%26password%3D` is `a`, then `password=`.
_WAF_DELIMITER = r"(?:25)*(?:26|3[Bb]|3[Dd]|3[Ff]|2[Ff]|23|20|22|27)"
_WAF_TOKEN = rf"(?:[A-Za-z0-9_.\-\[\]+]|%(?!{_WAF_DELIMITER})[0-9A-Fa-f]{{2}})"
_WAF_NAME_TOKENS = 1024
# A name is a run of tokens (at most `_WAF_NAME_TOKENS`), then `=` or `%3D`, then at least one value
# character. Each part is found on its own so that no start is tried inside a run already read to its
# end: one attempt per start cost up to 1024 characters of work per character of the text.
_WAF_RUN = re.compile(rf"{_WAF_TOKEN}+")
_WAF_START = re.compile(r"(?<!%)(?<!%[0-9A-Fa-f])")
_WAF_TERMINATOR = re.compile(r"=|%(?:25)*3[Dd]")
_WAF_VALUE_CHAR = re.compile(r"[^&;\s%]|%(?!(?:25)*(?:26|3[Bb]|20))")
_WAF_VALUE = re.compile(r"(?:[^&;\s%]|%(?!(?:25)*(?:26|3[Bb]|20)))+")
_WAF_JSON_ASSIGNMENT = re.compile(
    r"(?P<quote>[\"'])(?P<name>[^\"'\\]{1,1024})(?P=quote)(?P<colon>\s*:\s*)"
    r"(?P<value>\"(?:[^\"\\]|\\.)*(?:\"|$)|[^,}\]\s]+)"
)


def _secret_name(name: str) -> bool:
    """Whether a name in the request's text says it holds a credential, as it is written or decoded."""

    for _ in range(3):
        if WAF_SECRET_NAME.search(name) is not None:
            return True
        decoded = urllib.parse.unquote(name)
        if decoded == name:
            return False
        name = decoded
    return WAF_SECRET_NAME.search(name) is not None


def _name_start(text: str, begin: int, end: int) -> int | None:
    """Where the name in the run `text[begin:end]` starts: the first start the rule allows.

    The earliest token boundary at most `_WAF_NAME_TOKENS` tokens before `end` whose
    look-behind holds (a name does not start straight after `%` or `%X`).
    """

    start = begin
    if end - begin > _WAF_NAME_TOKENS:
        start = end
        for _ in range(_WAF_NAME_TOKENS):
            if start <= begin:
                break
            start -= 3 if start - 3 >= begin and text[start - 3] == "%" else 1
    while start < end and _WAF_START.match(text, start) is None:
        start += 3 if text[start] == "%" else 1
    return start if start < end else None


def _assignments(text: str) -> Iterator[tuple[str, int]]:
    """Each `name=value` of `text` as (name, where its value starts), left to right.

    A value is read only when its name is wanted, and a run of name characters
    is read once, so the work is one pass over the text (review 26-12-15, F-5).
    """

    position = 0
    while (run := _WAF_RUN.search(text, position)) is not None:
        begin, end = run.span()
        position = end
        terminator = _WAF_TERMINATOR.match(text, end)
        if terminator is None or _WAF_VALUE_CHAR.match(text, terminator.end()) is None:
            continue
        start = _name_start(text, begin, end)
        if start is None:
            continue
        position = terminator.end()
        yield text[start:end], position


def mask_assignments(text: str) -> str:
    """`text` with the value of each `name=value` (and `"name": value`) whose name is secret masked.

    The separators are `&`, `;` and white space, `=` may be written `%3D`, and
    the name may be percent-encoded; the rest of the text is left as it was.
    """

    #
    # The value is a look-ahead, so a value that is itself a URL (`next=/a?token=x`)
    # is looked through as well as the name before it.
    #
    pieces: list[str] = []
    taken = 0
    for name, start in _assignments(text):
        if start >= taken and _secret_name(name):
            value = _WAF_VALUE.match(text, start)
            end = value.end() if value is not None else start
            pieces.append(text[taken:start])
            pieces.append(WAF_MASKED)
            taken = end
    text = "".join(pieces) + text[taken:]

    def document(found: re.Match[str]) -> str:
        if not _secret_name(found["name"]):
            return found[0]
        quote = found["quote"] if found["value"][:1] in "\"'" else ""
        return f"{found['quote']}{found['name']}{found['quote']}{found['colon']}{quote}{WAF_MASKED}{quote}"

    return _WAF_JSON_ASSIGNMENT.sub(document, text)


def _secret_field(name: str) -> bool:
    """Whether the rule set's field is a part of the request that carries a credential (S1).

    A header that authenticates or carries a session, any cookie, and a header
    or an argument whose name says it holds a password, a token, a secret or
    an API key. Read from the name as the rule set writes it
    (`REQUEST_HEADERS:Authorization`, `ARGS:password`), whether or not an
    exception could name it.
    """

    collection, _, key = name.partition(":")
    collection = collection.upper()
    if collection.startswith("REQUEST_COOKIES"):
        return not collection.endswith("_NAMES")
    if collection.startswith("REQUEST_HEADERS") and not collection.endswith("_NAMES"):
        return key.lower() in WAF_SECRET_HEADERS or WAF_SECRET_NAME.search(key) is not None
    if collection.startswith("ARGS") and not collection.endswith("_NAMES"):
        return WAF_SECRET_NAME.search(key) is not None
    return False


def mask_value(field: str, value: str) -> str:
    """What the collector stores for `value` found in `field`, as far as it can be told."""

    if field and _secret_field(field):
        return WAF_MASKED
    return mask_assignments(value.replace("\0", ""))[:MAX_MATCHED]


# Each table with its primary key, in the order the pages are read.
TABLES: dict[str, tuple[str, ...]] = {
    "waf_finding_path": ("cluster", "object", "rule_id", "field", "hour", "path"),
}
PARTITION_KEY = ("occurred_at", "event_id")


def _partitions(connection: Connection) -> list[str]:
    return list(
        connection.execute(
            text(
                "select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid"
                " where i.inhparent = 'waf_match'::regclass order by c.relname"
            )
        ).scalars()
    )


def _mask_table(connection: Connection, table: str, key: Sequence[str]) -> None:
    columns = ", ".join(key)
    placeholders = ", ".join(f":k{i}" for i in range(len(key)))
    same = " and ".join(f"{column} = :k{i}" for i, column in enumerate(key))
    # Names of tables and columns are this file's own constants, never input.
    update = text(
        f'update "{table}" set matched = :new where {same} and matched = :old'  # noqa: S608
    )
    first = (
        f'select {columns}, field, matched from "{table}"'  # noqa: S608
        f" where matched <> :masked and (field || E'\\n' || matched) ~* :hint"
    )
    later = f" and ({columns}) > ({placeholders})"
    last = f" order by {columns} limit {PAGE}"
    after: dict[str, object] = {}
    while True:
        page = connection.execute(
            text(first + (later if after else "") + last),
            {"masked": WAF_MASKED, "hint": HINT, **after},
        ).fetchall()
        if not page:
            return
        changes = []
        for row in page:
            field, matched = row[len(key)], row[len(key) + 1]
            new = mask_value(field, matched)
            if new != matched:
                keys = {f"k{i}": value for i, value in enumerate(row[: len(key)])}
                changes.append({**keys, "new": new, "old": matched})
        if changes:
            connection.execute(update, changes)
        after = {f"k{i}": value for i, value in enumerate(page[-1][: len(key)])}


def upgrade() -> None:
    with op.get_context().autocommit_block():
        connection = op.get_bind()
        for partition in _partitions(connection):
            try:
                _mask_table(connection, partition, PARTITION_KEY)
            except ProgrammingError as error:
                # The day was dropped after it was listed.
                if getattr(error.orig, "sqlstate", None) != UNDEFINED_TABLE:
                    raise
        for table, key in TABLES.items():
            _mask_table(connection, table, key)
