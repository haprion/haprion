"""One safe YAML reader for every document the engine reads (review 2026-10-03, K7).

`yaml.safe_load` always uses PyYAML's pure-Python `SafeLoader`, even where the
installed PyYAML carries LibYAML. `CSafeLoader` builds the same safe types from
the same documents about six times faster (measured 26-10-04 on two CPUs: 1 000
object loads, 1.05 s against 0.17 s, the same models), and is still the safe loader: no Python
objects, no arbitrary tags. Where LibYAML is missing the Python loader is used,
so the result never depends on which one is installed - only the speed does.

Never `yaml.CLoader`, `yaml.Loader` or `unsafe_load`: every document here is
one a person or a node could have written.

And a key given twice in one mapping is refused, with the line it is on
(review 26-10-24, 15-02). Both loaders keep the last one without a word, so a
copied VIP block not yet renamed changed the first VIP's address, and with
`--prune` the first section's entries were removed.
"""

from __future__ import annotations

from typing import Any

import yaml

SafeLoader: type[yaml.SafeLoader] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

MERGE = "tag:yaml.org,2002:merge"
#
# What PyYAML's constructors and parser raise beside a YAMLError, for a value
# that does not fit its tag (measured 26-12-22): `!!bool x` a KeyError that holds
# the value, `!!int ""` an IndexError, `!!timestamp x` an AttributeError,
# `!!map [x]` a TypeError, a number past Python's limit a ValueError, and a
# document nested too deep a RecursionError.
#
NOT_BUILT = (
    ArithmeticError,
    AttributeError,
    LookupError,
    RecursionError,
    TypeError,
    ValueError,
)


class OurRefusal(yaml.constructor.ConstructorError):
    """A refusal this module words itself, so its problem text is safe to say.

    PyYAML's own problem texts quote the document: the tag `!secret`, the alias
    `*secret`, the character found. These say only what is wrong, never what the
    document holds.
    """


class UnreadableValue(yaml.YAMLError):
    """A scalar the safe constructors could not build.

    A number past Python's limit, a date out of range.
    """


class _UniqueKeys(SafeLoader):  # type: ignore[misc, valid-type]
    """The safe loader, refusing a mapping that names one key twice.

    The parser may be LibYAML's; the constructor is Python's either way, so this
    one method serves both. A merge key (`<<`) is not a key of the mapping, and
    a key given beside a merge is how YAML overrides what the merge brought.
    """

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen: set[Any] = set()
        for key_node, _value in node.value:
            if key_node.tag == MERGE:
                continue
            key = self.construct_object(key_node, deep=True)
            try:
                repeated = key in seen
            except TypeError:
                continue  # an unhashable key; the base refuses it below
            if repeated:
                raise OurRefusal(
                    "while reading a mapping",
                    node.start_mark,
                    "found a key a second time; each key may be given once",
                    key_node.start_mark,
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)  # type: ignore[no-any-return]


def failure(exc: Exception) -> str:
    """Why a document could not be read, as every tool says it: what is wrong and where.

    `not UTF-8 text at line N` for bytes that are not UTF-8, `not valid YAML at
    line N` for a YAML error that has a position, `not valid YAML: a value that
    cannot be read` for a scalar with none (a number too large to read), and a
    bare `not valid YAML` for any other error. Only the line, and a reason this
    module words itself: PyYAML's own reason quotes the document - the tag or
    alias somebody wrote where a password was meant - and a refusal travels to
    logs and to the `--json` answer a playbook reads.
    """

    if isinstance(exc, UnicodeDecodeError):
        data = exc.object
        line = (data.count(b"\n", 0, exc.start) if isinstance(data, bytes) else 0) + 1
        return f"not UTF-8 text at line {line}"
    if isinstance(exc, yaml.MarkedYAMLError):
        # A problem mark where PyYAML gives one, else the context's: either is a line.
        mark = exc.problem_mark or exc.context_mark
        where = f" at line {mark.line + 1}" if mark else ""
        reason = f": {exc.problem}" if isinstance(exc, OurRefusal) and exc.problem else ""
        return f"not valid YAML{where}{reason}"
    if isinstance(exc, UnreadableValue):
        return "not valid YAML: a value that cannot be read"
    return "not valid YAML"


def _line_of_character(text: str | bytes, position: int) -> int:
    """The line (counted from 0) of the first character a YAML document may not hold.

    `ReaderError.position` is in the reader's own unit: LibYAML counts UTF-8
    bytes even for a `str`, PyYAML's reader counts characters, and bytes that
    are not UTF-8 are counted in bytes by both. So the line is found in the text
    itself, not through the offset; the offset is only used where the text
    cannot be decoded.
    """

    if isinstance(text, bytes):
        try:
            decoded = text.decode("utf-8")
        except UnicodeDecodeError:
            return text.count(b"\n", 0, position)
    else:
        decoded = text
    found = yaml.reader.Reader.NON_PRINTABLE.search(decoded)
    if found is None:
        return decoded.count("\n", 0, position)
    return decoded.count("\n", 0, found.start())


def _without_the_document(exc: yaml.MarkedYAMLError, source: str) -> yaml.MarkedYAMLError:
    """The error with its line and nothing the document holds.

    PyYAML's own quotes the document twice: in its reason, and in the lines its
    marks carry. Our refusals are worded here and keep their reason.
    """

    ours = isinstance(exc, OurRefusal)
    mark = exc.problem_mark or exc.context_mark
    return (OurRefusal if ours else yaml.MarkedYAMLError)(
        problem=exc.problem if ours else "not valid YAML",
        problem_mark=yaml.error.Mark(source, mark.index, mark.line, mark.column, None, 0)
        if mark
        else None,
    )


def load(text: str | bytes, *, source: str = "YAML document", each_key_once: bool = True) -> Any:
    """`yaml.safe_load`, with LibYAML's safe loader when it is installed, and each key once.

    `each_key_once=False` reads a file another program owns as that program
    does: a node's Netplan file in its backup, which `netplan` accepts with a
    key given twice, and a restore must not refuse (review 26-10-25, 1-02).

    An error leaves here without PyYAML's own behind it (`from None`): a reader
    raises its refusal from the error, and a program that does not catch the
    refusal prints every cause (26-12-22).
    """

    loader = _UniqueKeys if each_key_once else SafeLoader
    try:
        return yaml.load(text, Loader=loader)  # noqa: S506 - a safe loader, never yaml.Loader
    except yaml.reader.ReaderError as exc:
        # A character YAML does not allow. PyYAML says which one, and where only
        # as an offset; this says the line and nothing from the document.
        end = max(exc.position, 0) if isinstance(exc.position, int) else 0
        line = _line_of_character(text, end)
        raise OurRefusal(
            None,
            None,
            "found a character a YAML document may not hold",
            yaml.error.Mark(source, end, line, 0, None, 0),
        ) from None
    except yaml.MarkedYAMLError as exc:
        raise _without_the_document(exc, source) from None
    except NOT_BUILT:
        raise UnreadableValue(f"{source}: invalid scalar value") from None
