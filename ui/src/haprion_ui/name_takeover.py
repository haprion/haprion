"""An exact name let go that a subdomain (`*.suffix`) answers from then on (B635, 27).

An exact name wins over a subdomain, so `old.apps.example.com` on one proxy is
kept from the proxy that answers `*.apps.example.com`. Take the first proxy
away, or the name out of it, and the address does not go quiet: it shows the
other proxy, with that one's access rules. Nothing refuses it, and it may be
what somebody wants; it is said where the change is confirmed.

Judged for the publish as a whole - every saved change beside what is
published, on the saved network where there is one - since a name moved to
another proxy in the same publish goes nowhere. By the generator's own rules:
one label for the `*`, and only within a generated frontend, which is a VIP
and a port. A name that keeps an exact owner anywhere on the cluster is not
listed: it was moved, not let go.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from haprion.config import Network
from haprion.generate import GeneratorError, object_frontends, vip_of
from haprion.proxy_model import ModelError, Proxy, is_wildcard, load_proxy, wildcard_matches

from haprion_ui.objects import ObjectView


@dataclass(frozen=True, slots=True)
class Takeover:
    hostname: str
    owner: str
    #
    # False where it could not be worked out which addresses the two are
    # served on: then the other proxy may answer the name.
    #
    certain: bool = True


def _read(name: str, document: str) -> Proxy | None:
    try:
        return load_proxy(name, document.encode())
    except (ModelError, UnicodeError):
        return None


def _frontends(name: str, document: str, network: Network | None) -> tuple[str, ...]:
    """The generated frontends the object is answered in; none where that is not known."""

    proxy = _read(name, document)
    if proxy is None or network is None:
        return ()
    try:
        return tuple(object_frontends(proxy, vip_of(proxy, network.vips, network.default_vip)))
    except GeneratorError:
        return ()


def _exact(hostnames: Iterable[str]) -> list[str]:
    return [hostname for hostname in hostnames if not is_wildcard(hostname)]


def claimed(saved: Iterable[Any]) -> dict[str, str]:
    """Each name a saved object holds, a subdomain included, and that object."""

    found = {}
    for row in saved:
        proxy = None if row.deleted else _read(row.object_id, row.yaml)
        if proxy is not None:
            found.update(dict.fromkeys(proxy.hostnames, row.object_id))
    return found


def takeovers(
    stored: Sequence[ObjectView], saved: Iterable[Any], network: Network | None
) -> Mapping[str, tuple[Takeover, ...]]:
    """What each saved change lets go of and a subdomain takes over, by the change's object.

    `saved` is the publish's rows (`object_id`, `yaml`, `deleted`, `replaces`),
    `network` the description it is made with.
    """

    before = {view.name: view for view in stored}
    names = {view.name: view.hostnames for view in stored}
    documents = {view.name: view.document for view in stored}
    #
    # The object each row was: itself, or the one it takes the name from.
    #
    was: dict[str, str] = {}
    unreadable: set[str] = set()
    rows = list(saved)
    for row in rows:
        origin = row.replaces if row.replaces in before else row.object_id
        was[row.object_id] = origin
        names.pop(origin, None)
        documents.pop(origin, None)
    for row in rows:
        if row.deleted:
            continue
        proxy = _read(row.object_id, row.yaml)
        if proxy is None:
            unreadable.add(row.object_id)
            continue
        names[row.object_id] = tuple(proxy.hostnames)
        documents[row.object_id] = row.yaml

    kept = {hostname for hostnames in names.values() for hostname in _exact(hostnames)}
    found: dict[str, tuple[Takeover, ...]] = {}
    for name, origin in was.items():
        view = before.get(origin)
        if view is None or name in unreadable:
            continue
        here = view.frontends or _frontends(origin, view.document, network)
        taken = []
        for hostname in sorted(set(_exact(view.hostnames)) - kept):
            for owner, hostnames in sorted(names.items()):
                if owner == name or not any(
                    wildcard_matches(pattern, hostname) for pattern in hostnames
                ):
                    continue
                there = _frontends(owner, documents[owner], network)
                if here and there and not set(here) & set(there):
                    continue
                taken.append(Takeover(hostname, owner, certain=bool(here and there)))
        if taken:
            found[name] = tuple(taken)
    return found
