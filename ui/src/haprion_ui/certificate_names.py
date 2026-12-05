"""*Named by* on a certificate's details: which proxies' configuration names it (B552).

Beside *Published to*, which says where the file goes, this says what is
configured to use it: an object's listener, a pool verifying against it as a
CA (by its form or in its advanced config), and the clusters whose default
certificate it is. The engine's own `certificate_uses` decides what an object
names, so the page, the deletion guards and the generator agree.

The stored objects are the cluster's committed configuration as the cache last
read it; a saved change and a draft are this interface's work on top. Each is
said for what it is, and none of it is a claim about what a node serves. What
could not be read is said too: a cluster's proxies, or one stored proxy.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from haprion.config import ConfigError
from haprion.proxy_model import CertificateUse, ModelError, certificate_uses, load_proxy

from haprion_ui import objects
from haprion_ui.db import DRAFT, SAVED, ClusterObjects, ProxyDraft

#
# How the work on top of a stored object stands to the certificate, as the
# line under *Named by* says it.
#
NOTES = {
    "saved": "saved change, not published",
    "draft": "only in a draft",
    f"changed:{SAVED}": "the saved change names another",
    f"changed:{DRAFT}": "the draft names another",
    f"removed:{SAVED}": "the saved change removes the proxy",
    f"removed:{DRAFT}": "the draft removes the proxy",
}


@dataclass(frozen=True, slots=True)
class NamedBy:
    """One line under *Named by*."""

    cluster: str
    proxy: str = ""
    """Empty for the cluster's default certificate."""

    authority: bool = False
    pool: str = ""
    """For an authority, the pool whose form chose it; empty where advanced config names it."""

    stage: str = ""
    """Empty where the stored object names it and the work on top keeps it; a key of `NOTES` otherwise.

    The layers are asked in publish order: the saved change first (it goes out
    with the next publish), the draft only where the saved change keeps the use
    or there is none.
    """

    unread: bool = False
    """Nothing is said of what could not be read.

    With only `cluster` set, the cluster's proxies were not read; with `proxy`
    too, that one stored proxy was (the cluster's others were).
    """

    @property
    def note(self) -> str:
        return NOTES.get(self.stage, "")


def _uses(document: str, name: str, certificate: str) -> tuple[CertificateUse, ...]:
    """What one document names of `certificate`; nothing for a document the engine cannot read.

    A draft that does not parse could not be published either, so it names
    nothing a publish would use (as the deletion check reads it).
    """

    try:
        proxy = load_proxy(name, document.encode("utf-8"))
    except (ModelError, ConfigError, UnicodeError):
        return ()
    return tuple(use for use in certificate_uses(proxy) if use.certificate == certificate)


def named_by(
    certificate: str,
    clusters: Sequence[str],
    object_rows: Iterable[ClusterObjects],
    work: Mapping[str, Sequence[ProxyDraft]],
    defaults: Mapping[str, str | None],
) -> tuple[NamedBy, ...]:
    """Every line for `certificate`, in the clusters listed: defaults first, then proxies by name.

    A listed cluster whose proxies could not be read ends the list as one line
    of its own, and a stored proxy that could not be read in a cluster that was
    gets one line before it: a reader replacing a certificate must not take
    silence for "nothing left to change".

    `work` is each cluster's drafts and saved changes, a row that removes its
    object included; `defaults` each cluster's default certificate, where its
    reading says.
    """

    listed = set(clusters)
    lines = [
        NamedBy(cluster)
        for cluster in clusters
        if defaults.get(cluster) is not None and defaults.get(cluster) == certificate
    ]
    stored: dict[tuple[str, str], tuple[CertificateUse, ...]] = {}
    damaged: list[NamedBy] = []
    read: set[str] = set()
    for reading in object_rows:
        cluster = reading.cluster
        if cluster not in listed:
            continue
        if isinstance(reading.result, Mapping) and isinstance(reading.result.get("objects"), list):
            read.add(cluster)
        for view in objects.cluster_object_views(reading):
            if view.readable:
                stored[(cluster, view.name)] = _uses(view.document, view.name, certificate)
            else:
                damaged.append(NamedBy(cluster, view.name, unread=True))
    layers: dict[tuple[str, str], dict[str, ProxyDraft]] = {}
    for cluster, drafts in work.items():
        if cluster not in listed:
            continue
        for row in drafts:
            layers.setdefault((cluster, row.object_id), {})[row.stage] = row
    proxies: list[NamedBy] = []
    for key in sorted(set(stored) | set(layers)):
        cluster, name = key
        rows = layers.get(key, {})
        named = stored.get(key, ())
        if named:
            stage = ""
            # In publish order: the saved change goes out with the next
            # publish, so it speaks first; the draft on top only where the
            # saved change keeps the use (or there is none).
            for layer in (SAVED, DRAFT):
                top = rows.get(layer)
                if top is None:
                    continue
                if top.deleted:
                    stage = f"removed:{layer}"
                elif not _uses(top.yaml, name, certificate):
                    stage = f"changed:{layer}"
                if stage:
                    break
            proxies.extend(_lines(cluster, name, named, stage))
            continue
        for layer, stage in ((SAVED, "saved"), (DRAFT, "draft")):
            layered = rows.get(layer)
            uses = (
                () if layered is None or layered.deleted else _uses(layered.yaml, name, certificate)
            )
            if uses:
                proxies.extend(_lines(cluster, name, uses, stage))
                break
    unread = [NamedBy(cluster, unread=True) for cluster in clusters if cluster not in read]
    return (
        *lines,
        *proxies,
        *sorted(damaged, key=lambda line: (line.cluster, line.proxy)),
        *unread,
    )


def _lines(cluster: str, name: str, uses: Sequence[CertificateUse], stage: str) -> list[NamedBy]:
    return [
        NamedBy(cluster, name, authority=use.kind == "authority", pool=use.pool, stage=stage)
        for use in uses
    ]
