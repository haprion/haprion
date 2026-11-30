"""The answer to *Check HTTP-01*, drawn from the engine's own sentences.

The words are `Check.sentence()` and nothing else: the page only marks the
name and its `http://name/` address as code. A sentence the page composed
itself could drift from the terminal's. Several names are a line each, and
where they were checked from is said once below them, as the terminal says
it (pass Ä).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

from haprion.http01_check import Check, CheckError, answer_lines

from haprion_ui.certificate_form import FormProblem


@dataclass(frozen=True)
class Answer:
    """A status colour and the sentence as (text, is_code) pieces; joined, the sentence.

    No colour is a line that answers nothing itself: where the names were
    checked from.
    """

    tone: str
    pieces: tuple[tuple[str, bool], ...]

    @property
    def text(self) -> str:
        return "".join(text for text, _ in self.pieces)


def _pieces(sentence: str, name: str) -> tuple[tuple[str, bool], ...]:
    """The sentence cut at the name and its address, which are the code pieces."""

    #
    # Not a name inside a longer one: `app.example.com` in the sentence is
    # the name, `x.app.example.com` in a redirect's words is not.
    #
    quoted = re.escape(name)
    pattern = re.compile(rf"(?<![\w.-])(?:http://{quoted}/|{quoted})(?!\.?[\w-])")
    pieces: list[tuple[str, bool]] = []
    position = 0
    for match in pattern.finditer(sentence):
        if match.start() > position:
            pieces.append((sentence[position : match.start()], False))
        pieces.append((match.group(), True))
        position = match.end()
    if position < len(sentence):
        pieces.append((sentence[position:], False))
    return tuple(pieces)


def _answer(check: Check, sentence: str) -> Answer:
    tone = "healthy" if check.answer == "reached" else "critical"
    return Answer(tone, _pieces(sentence, check.name))


def of_check(check: Check, *, where_from: bool = True) -> Answer:
    return _answer(check, check.sentence(where_from=where_from))


def of_checks(checks: Sequence[Check]) -> tuple[Answer, ...]:
    """A line per name, and where it was checked from once when something was fetched.

    The lines are the engine's (`answer_lines`), the terminal's too. One name
    is one line, the sentence whole, so the card keeps its height when the
    answer arrives.
    """

    return tuple(
        Answer("", ((line, False),)) if check is None else _answer(check, line)
        for check, line in answer_lines(checks)
    )


def of_error(error: CheckError | FormProblem) -> Answer:
    return Answer("critical", ((str(error), False),))
