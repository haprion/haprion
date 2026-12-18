"""What one WAF exception covers of another, and of a finding (B597, B601).

An exception lets a rule through on a field and on paths, and a narrower
exception beside a wider one lets nothing more through. The page, the editor
and `haprion-objects apply` all ask the same question - does this exception
cover that field on those paths - so the answer is given here once. The
model does not refuse a covered exception (an object stored with one is read
as before); the readers say so.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from haprion.proxy_model import WafException, waf_field_key, waf_path_covers


def covers(exception: WafException, rule: int, field: str, paths: Iterable[str]) -> bool:
    """Whether the exception lets the rule through wherever it was found.

    The same rule; an exception on no field covers every field and one on a
    field only that field (a key without regard to case, `waf_field_key`); an exception on no paths covers every path and one
    on paths covers a path that one of them covers (`waf_path_covers`, which
    reads `*` for a segment).
    """

    if rule != exception.rule or (
        exception.field and waf_field_key(exception.field) != waf_field_key(field)
    ):
        return False
    return not exception.paths or all(
        any(waf_path_covers(pattern, path) for pattern in exception.paths) for path in paths
    )


def covers_exception(covering: WafException, covered: WafException) -> bool:
    """Whether `covering` lets through everything `covered` does.

    An exception on no paths is every path, which one on paths does not
    cover, whatever it lists.
    """

    if covering.paths and not covered.paths:
        return False
    return covers(covering, covered.rule, covered.field, covered.paths)


def covering_exceptions(exceptions: Sequence[WafException]) -> dict[int, int]:
    """For each exception another one covers, its place and the place of the first that does.

    Two that cover each other let through the same: only the later is
    covered, by the earlier, so that removing every one this names leaves
    an object that lets through exactly what it did (B602).
    """

    found: dict[int, int] = {}
    for place, exception in enumerate(exceptions):
        for other, candidate in enumerate(exceptions):
            if other == place or not covers_exception(candidate, exception):
                continue
            if place < other and covers_exception(exception, candidate):
                continue
            found[place] = other
            break
    return found


def shown_field(field: str) -> str:
    """The part of the request as a person names it: `q` for `ARGS:q`, a header by its name."""

    collection, separator, key = field.partition(":")
    if not separator:
        return {
            "REQUEST_FILENAME": "path",
            "REQUEST_BASENAME": "file name",
            "REQUEST_URI": "address",
            "REQUEST_URI_RAW": "address",
            "REQUEST_LINE": "request line",
            "REQUEST_BODY": "body",
            "QUERY_STRING": "query",
        }.get(collection, field.lower())
    if collection in ("ARGS", "ARGS_GET", "ARGS_POST"):
        return key.removeprefix("json.")
    if collection in ("REQUEST_COOKIES", "REQUEST_COOKIES_NAMES"):
        return f"cookie {key}"
    if collection in ("ARGS_NAMES",):
        return f"field name {key}"
    return key


def field_words(field: str) -> tuple[str, str]:
    """The kind of part a field is and its name, as *Allow…* says them (26-12-08).

    `("parameter", "c")` for `ARGS:c`, `("cookie", "session")`, `("header",
    "User-Agent")`; a part without a name of its own is all name: `("", "path")`.
    "The field c" said nothing about where c was.
    """

    collection, separator, key = field.partition(":")
    if not separator:
        return "", shown_field(field)
    kind = {
        "ARGS": "parameter",
        "ARGS_GET": "parameter",
        "ARGS_POST": "parameter",
        "ARGS_NAMES": "parameter name",
        "REQUEST_COOKIES": "cookie",
        "REQUEST_COOKIES_NAMES": "cookie name",
        "REQUEST_HEADERS": "header",
        "REQUEST_HEADERS_NAMES": "header name",
    }.get(collection, "field")
    return kind, key.removeprefix("json.") if kind == "parameter" else key


def where(field: str, paths: Iterable[str], name: str) -> str:
    """Where an exception applies, in words."""

    said = " ".join(filter(None, field_words(field))) if field else ""
    listed = ", ".join(paths)
    if said and listed:
        return f"{said} on {listed}"
    if said:
        return f"{said}, every path"
    if listed:
        return listed
    return f"Everywhere on {name}"


def coverage_warnings(name: str, exceptions: Sequence[WafException]) -> list[str]:
    """One sentence for each exception of the object that another covers."""

    said = []
    for place, other in covering_exceptions(exceptions).items():
        covered, covering = exceptions[place], exceptions[other]
        said.append(
            f"{name}: the exception for {covered.rule} on {_scope(covered, name)} is covered by "
            f"the one on {_scope(covering, name)}; it lets nothing more through and can be removed."
        )
    return said


def _scope(exception: WafException, name: str) -> str:
    """The words of `where`, for a sentence: an exception on everything is not 'Everywhere on x'."""

    if not exception.field and not exception.paths:
        return "everything"
    return where(exception.field, exception.paths, name)
