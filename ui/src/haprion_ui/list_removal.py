"""Whether a path list or a blocklist may be removed now, one answer for the page and the route.

The remove pages said "No proxy names it" beside the proxies that did, and
over a usage nobody could tell because a cluster was not read; the
blocklist's *Remove* stayed enabled in that case and the route refused it
afterwards (review 26-12-01, U3). The page's sentence, its consequences and
its button, and the route's refusal, now all come from this.

The queue is the fourth state, and stays with the page: it is the job the
page follows (`certificate_job`), not a fact about the list.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from haprion_ui import db, objects

type Users = Callable[[Any, str], dict[str, tuple[str, ...]]]
type InUse = Callable[[str, Mapping[str, Sequence[str]]], str]


@dataclass(frozen=True, slots=True)
class Removal:
    state: Literal["free", "in_use", "unknown"]
    """`free` names nothing; `in_use` is named by an object; `unknown` cannot be told."""
    sentence: str = ""
    """Why it may not be removed: who names it, or which cluster was not read."""

    @property
    def allowed(self) -> bool:
        return self.state == "free"


def unread(connection: Any, readings: Sequence[db.ClusterObjects]) -> tuple[str, ...]:
    """The clusters whose objects the poller has no good reading of."""

    listed = db.cluster_list(connection)
    clusters = set(listed) if listed is not None else {reading.cluster for reading in readings}
    read = {r.cluster for r in readings if objects.was_read(r)}
    return tuple(sorted(clusters - read))


def unread_sentence(connection: Any) -> str:
    """Why the lists' use cannot be told yet, or `""` when every cluster has been read."""

    missing = unread(connection, db.cluster_objects(connection))
    if not missing:
        return ""
    return f"{', '.join(missing)} could not be read; try again when the poller has read it."


def removal(connection: Any, name: str, *, users: Users, in_use: InUse) -> Removal:
    used = users(connection, name)
    if used:
        return Removal("in_use", in_use(name, used))
    if not_read := unread_sentence(connection):
        return Removal("unknown", not_read)
    return Removal("free")
