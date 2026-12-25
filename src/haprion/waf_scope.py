"""What one WAF exception covers of another, and of a finding (B597, B601).

An exception lets a rule through on a field and on paths, and a narrower
exception beside a wider one lets nothing more through. The page, the editor
and `haprion-objects apply` all ask the same question - does this exception
cover that field on those paths - so the answer is given here once. The
model does not refuse a covered exception (an object stored with one is
accepted); the readers say so.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from haprion.crs import Reads
from haprion.proxy_model import (
    WAF_KEYED_FIELDS,
    WAF_KEYLESS_FIELDS,
    ModelError,
    PatchException,
    Proxy,
    WafException,
    load_proxy,
    waf_field_key,
    waf_path_covers,
    waf_scope_key,
)


def covers(exception: WafException, rule: int, field: str, paths: Iterable[str]) -> bool:
    """Whether the exception lets the rule through wherever it was found.

    The same rule; an exception on no field covers every field and one on a
    field only that field (a key without regard to case, `waf_field_key`); an
    exception on no paths covers every path and one on paths covers a path that
    one of them covers (`waf_path_covers`, which reads `*` for a segment).
    """

    if rule != exception.rule or (
        exception.field and waf_field_key(exception.field) != waf_field_key(field)
    ):
        return False
    return not exception.paths or all(
        any(waf_path_covers(pattern, path) for pattern in exception.paths) for path in paths
    )


_NAMEABLE = frozenset(WAF_KEYED_FIELDS) | frozenset(WAF_KEYLESS_FIELDS)


def unread_field(rule: int, field: str, reads: Mapping[int, Reads] | None) -> str:
    """Why an exception for `field` on `rule` would change nothing, or an empty string (B605, B608).

    The engine takes a field out of what the rule reads, so it works only where
    the rule's first link reads the field's collection without counting it
    (`crs.installed_reads`, the installed rule set) and, for a keyed field,
    reads all of its keys or this one (without regard to case, as the engine
    does): `ARGS:q` for a rule that reads `ARGS`, not `ARGS_GET:q`;
    `REQUEST_HEADERS:User-Agent` for a rule that reads that header, not
    `REQUEST_HEADERS:X-Token`; `QUERY_STRING` only for a rule that reads
    `QUERY_STRING`. Nothing is said where the rule set could not be read, the
    rule is not one it defines, or the field is no part of a request an
    exception names.
    """

    collection, separator, key = field.partition(":")
    if separator:
        if collection not in WAF_KEYED_FIELDS:
            return ""
    elif collection not in WAF_KEYLESS_FIELDS:
        return ""
    if reads is None or rule not in reads:
        return ""
    read = reads[rule]
    if collection in read:
        keys = read[collection]
        if keys is None or not separator:
            return ""
        wanted = waf_field_key(key)
        if any(waf_field_key(known) == wanted for known in keys):
            return ""
        only = ", ".join(sorted(keys, key=waf_field_key))
        return (
            f"rule {rule} reads {collection} only as {only}, not {key}, so an exception for "
            f"{field} would change nothing"
        )
    named = sorted(name for name in read if name in _NAMEABLE)
    if not named:
        return (
            f"rule {rule} reads no named part of the request, so an exception for {field} would "
            "change nothing; allow the whole rule or a path instead"
        )
    return (
        f"rule {rule} reads {', '.join(named)}, not {collection}, so an exception for {field} "
        "would change nothing"
    )


def unread_new_fields(
    proxy: Proxy, before: Proxy | None, reads: Mapping[int, Reads] | None
) -> list[str]:
    """One sentence for each exception of `proxy` that is new and would change nothing.

    The same sentence in the editor and in `haprion-objects apply`. An exception
    the object already had is read as before: only a new one is refused.
    """

    if proxy.waf is None:
        return []
    had = (
        {waf_scope_key(e.rule, e.field, e.paths) for e in before.waf.exceptions}
        if before is not None and before.waf is not None
        else set()
    )
    said = []
    for place, exception in enumerate(proxy.waf.exceptions):
        if waf_scope_key(exception.rule, exception.field, exception.paths) in had:
            continue
        why = unread_field(exception.rule, exception.field, reads)
        if why:
            said.append(f"{proxy.name}.waf.exceptions[{place}].field {why}")
    return said


def said_together(sentences: Sequence[str]) -> str:
    """The sentences of `unread_new_in` as one message: every exception that changes nothing, not the first.

    A person told of the first learns of the second only after fixing it.
    """

    return "; ".join(sentences)


def unread_new_in(
    name: str,
    document: str,
    before: str | None,
    reads: Mapping[int, Reads] | None,
    *,
    before_name: str | None = None,
) -> list[str]:
    """`unread_new_fields` for two documents: the one written and the one it replaces, if any.

    `before_name` is the name `before` is stored under where that is not the
    name written: the editor renames an object, and its exceptions are read as
    before (B606). Where it is not given, `before` is the same object under the
    same name - `haprion-objects apply` knows no rename, so a new name is a new
    object with no earlier document.
    """

    if reads is None:
        return []
    try:
        proxy = load_proxy(name, document.encode())
    except ModelError:
        return []
    try:
        earlier = load_proxy(before_name or name, before.encode()) if before else None
    except ModelError:
        earlier = None
    return unread_new_fields(proxy, earlier, reads)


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
    if collection == "FILES":
        return f"upload {key}"
    if collection == "FILES_NAMES":
        return f"upload field name {key}"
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
        "FILES": "upload field",
        "FILES_NAMES": "upload field name",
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


def coverage_warnings(
    name: str,
    exceptions: Sequence[WafException],
    patches: Sequence[PatchException] = (),
) -> list[str]:
    """One sentence for each exception of the object that another covers.

    A virtual patch is let through by name and paths alone (B628), so one is
    compared with the others for the same patch.
    """

    by_patch: dict[str, list[WafException]] = {}
    for patch in patches:
        by_patch.setdefault(patch.patch, []).append(WafException(rule=0, paths=patch.paths))
    said = []
    for what, listed in (("", list(exceptions)), *by_patch.items()):
        for place, other in covering_exceptions(listed).items():
            covered, covering = listed[place], listed[other]
            said.append(
                f"{name}: the exception for {what or covered.rule} ({_scope(covered, name)}) is "
                f"covered by the one on {_scope(covering, name)}; it lets nothing more through "
                "and can be removed."
            )
    return said


def unread_warnings(
    name: str, exceptions: Sequence[WafException], reads: Mapping[int, Reads] | None
) -> list[str]:
    """One sentence for each exception of the object that lets nothing through (B605, B608).

    What the model accepts and the engine takes out of nothing: one stored
    before the check, or in a rule set that has since changed. Never a refusal;
    said where the editor and `haprion-objects apply` say the rest, in the
    reason the page gives as its hover (`unread_field`).
    """

    return [
        f"{name}: the exception for {exception.rule} ({_scope(exception, name)}) lets nothing "
        f"through: {why}."
        for exception in exceptions
        if (why := unread_field(exception.rule, exception.field, reads))
    ]


def _scope(exception: WafException, name: str) -> str:
    """The words of `where`, for a sentence: an exception on everything is not 'Everywhere on x'."""

    if not exception.field and not exception.paths:
        return "everything"
    return where(exception.field, exception.paths, name)
