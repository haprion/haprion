"""Characters that need a name in a refusal."""

import re
import unicodedata


def code_point(character: str) -> str:
    return f"U+{ord(character):04X}"


def unprintable(text: str) -> str | None:
    return next((code_point(c) for c in text if not c.isprintable()), None)


def suffix(found: str | None) -> str:
    return f" ({found})" if found else ""


#
# Every control character, a tab included (B450, X05): RFC 9110 does not allow
# most of them in a field value, and the model refuses all of them where a value
# is saved. The generator's own check (`ASCII_CONTROL`) is only
# C0 and DEL, so it must never see a C1 one: the model refuses U+0080 to U+009F
# too, because nothing draws them, a person who copies one cannot see what the
# rule holds, and the messages that say "control characters" mean them. A
# refusal names the character (`control_character`), as one of an invisible
# character does.
#
CONTROL_IN_VALUE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def control_character(text: str) -> str | None:
    """The first control character in `text` that does not show as one, as `U+0092`, or None.

    A line break is left to the messages that say "line breaks": it is drawn as one.
    """

    for found in CONTROL_IN_VALUE.finditer(text):
        if found.group() not in "\r\n":
            return code_point(found.group())
    return None


#
# Text HAProxy compares byte for byte, which a person copies out of a web page:
# a no-break space or a zero-width space looks like nothing or like a space and
# is neither, so the rule that holds one meets only a request that holds the
# same bytes. Format characters (zero-width, bidirectional controls, a byte
# order mark), line and paragraph separators, and every space but U+0020.
#
_INVISIBLE_CATEGORIES = frozenset({"Cf", "Zl", "Zp", "Zs"})


def invisible_character(text: str) -> str | None:
    """The first character in `text` a person cannot see as what it is, as `U+200B`, or None."""

    for character in text:
        if character != " " and unicodedata.category(character) in _INVISIBLE_CATEGORIES:
            return code_point(character)
    return None


ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#
# What the model keeps in an object's advanced config: a tab is a separator in
# HAProxy's grammar, and a pasted line has it between words as often as not.
#
ASCII_CONTROL_BUT_TAB = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


#
# Below this, a code point in the text is a control character: a terminal
# escape or a NUL that would land in a file HAProxy reads and in pages the
# interface draws. A tab is a separator in HAProxy's grammar and is kept.
#
ADVANCED_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


LINE_BREAK = re.compile(r"[\x85\u2028\u2029]")


def comment_control(character: str) -> bool:
    return unicodedata.category(character) in ("Cc", "Zl", "Zp")


def path_space_or_control(text: str) -> str | None:
    return next((c for c in text if c.isspace() or ASCII_CONTROL.fullmatch(c)), None)
