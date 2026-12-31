"""The proxies as the next publish leaves them: the newest version with what is saved over it.

A draft is unfinished and never goes out, so it is never in here (B257).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from haprion.config import Network
from haprion.objects import objects_result

from haprion_ui import db, objects


def _over(stored: Sequence[objects.ObjectView], saved: Sequence[db.ProxyDraft]) -> dict[str, str]:
    """Every proxy's document after the publish, by name.

    What goes is taken away before what comes is added: a new proxy may take
    the name another one is renamed from.
    """

    documents = {view.name: view.document for view in stored}
    for row in saved:
        if row.replaces and row.replaces != row.object_id:
            documents.pop(row.replaces, None)
        if row.deleted:
            documents.pop(row.object_id, None)
    documents.update({row.object_id: row.yaml for row in saved if not row.deleted})
    return documents


def listed(documents: Mapping[str, str], network: Network | None) -> dict[str, objects.ObjectView]:
    """Documents that are in no version, by name, as the engine's own listing reads them."""

    found: Any = objects_result(
        {f"managed/proxies/{name}.yaml": text.encode("utf-8") for name, text in documents.items()},
        "0" * 40 if documents else None,
        network=network,
    )["objects"]
    return {view.name: view for view in map(objects.object_view, found) if view is not None}


def views(
    stored: Sequence[objects.ObjectView],
    layers: Iterable[db.ProxyDraft],
    network: Network | None,
    *,
    network_changed: bool = False,
) -> tuple[objects.ObjectView, ...]:
    """The next version's proxies, by name, read by the engine's own listing.

    `layers` is every saved change and draft of the cluster; the drafts are
    left out here, so that no caller has to remember it. `network` is the
    description the publish goes out with. A proxy nothing is saved for is as
    it was read, unless `network_changed`: a saved description may move any of
    them, and all are read again.
    """

    saved = [row for row in layers if row.stage == db.SAVED]
    documents = _over(stored, saved)
    kept = {} if network_changed else {view.name: view for view in stored}
    again = {
        name: text
        for name, text in documents.items()
        if name not in kept or kept[name].document != text
    }
    read = listed(again, network)
    return tuple(
        read[name] if name in read else kept[name]
        for name in sorted(documents)
        if name in read or name in kept
    )
