"""*Test a path* on an object's page (B496, 7): the field, and the answer under it.

The answer is the engine's (`haprion.path_test`), the sentence
`haprion-objects --path` prints. This module adds only what the page knows and
the terminal does not: a saved change and a draft on top of the stored object,
either of which the same test can be asked about instead (B551, B549).
"""

from __future__ import annotations

from dataclasses import dataclass

from haprion.path_test import PathRefused, answer
from haprion.proxy_model import Route

from haprion_ui.db import ProxyDraft

#
# The documents a path can be tested on, in the order they are layered: the
# stored object, the saved change that goes out with the next publish, and the
# draft over it. The keys are the field's `variant` values.
#
STORED, SAVED, DRAFT = "stored", "saved", "draft"
LABELS = {STORED: "Stored", SAVED: "Saved change", DRAFT: "Draft"}


@dataclass(frozen=True, slots=True)
class PathQuestion:
    asked: str
    """What the field holds: the path asked, or empty before anything was."""

    answer: str = ""
    tone: str = "unknown"
    notes: tuple[str, ...] = ()
    variants: tuple[tuple[str, str], ...] = ()
    """The documents offered, as (value, label); empty where the stored object is the only one."""

    variant: str = STORED
    """The one tested, and the one the field offers next."""

    route: Route | None = None
    """The route the path takes, for a page that draws the routes."""


def path_question(
    name: str,
    document: str | None,
    asked: str | None,
    saved: ProxyDraft | None = None,
    draft: ProxyDraft | None = None,
    variant: str | None = None,
) -> PathQuestion | None:
    """The field and its answer, or None where the object does not route by path.

    `document` is the stored object's text, None for a proxy that is not an
    http or https object stored here. `saved` and `draft` are the work on top
    of it; one that removes the object has no document to test, and is not
    offered. `variant` is the one asked for: an unknown value is the stored
    object, as the field starts. Asked for work that is no longer there - it
    was published or discarded since the answer was linked - the field says so
    rather than answering from another document.
    """

    if document is None:
        return None
    work = {
        stage: row.yaml
        for stage, row in ((SAVED, saved), (DRAFT, draft))
        if row is not None and not row.deleted
    }
    variants = tuple((key, LABELS[key]) for key in (STORED, *work)) if work else ()
    chosen = variant if variant in work else STORED
    if asked is None or asked == "":
        return PathQuestion(asked="", variants=variants, variant=chosen)
    if variant in (SAVED, DRAFT) and variant not in work:
        gone = "draft" if variant == DRAFT else "saved change"
        return PathQuestion(
            asked=asked,
            answer=f"This proxy has no {gone} now",
            tone="warning",
            variants=variants,
            variant=chosen,
        )
    tested = work.get(chosen, document)
    try:
        found = answer(name, tested, asked)
    except PathRefused as exc:
        return PathQuestion(
            asked=asked, answer=str(exc), tone="critical", variants=variants, variant=chosen
        )
    route = found.route
    if route is None:
        tone = "warning"
    elif route.redirect is not None:
        tone = "info"
    else:
        tone = "healthy"
    return PathQuestion(
        asked=asked,
        answer=found.sentence,
        tone=tone,
        notes=found.notes,
        variants=variants,
        variant=chosen,
        route=route,
    )
