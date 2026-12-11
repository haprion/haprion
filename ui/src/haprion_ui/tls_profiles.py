"""*Settings → TLS profiles*: the card, the profile's form and the Network page's choice.

A cluster's own profiles are part of its `managed/cluster.yaml` and published
with the cluster (B579): a save here is a saved settings change, as *Logs &
metrics* makes one, and the card shows what the next publish carries - the
saved draft's profiles, else the published ones - with *Not published* on a
profile the live configuration does not have yet. The three built-in profiles
are the ones every VIP could name before (B572): on every cluster, never
changed, only copied. A profile's curves are *Node default* until somebody
chooses them (B580).
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from haprion import cluster_settings, labels
from haprion.config import ConfigError
from haprion.tls_policy import (
    BUILT_IN_LABELS,
    BUILT_IN_PROFILES,
    CURVE_NAMES,
    MAX_DESCRIPTION,
    TLS_1_2_CIPHER_NAMES,
    TLS_1_3_SUITE_NAMES,
    VERSION_LABELS,
    VERSIONS,
    TlsProfile,
)

from haprion_ui.cluster_settings_page import FormProblem

CARD = "/settings#tls-profiles"
NEW = "/settings/tls-profiles/new"
#
# The card's order for the built-in three, as the mock has them (B572); the
# Network page's choice keeps the order it has always had.
#
CARD_ORDER = ("intermediate", "modern", "tls12only")
CHOICE_ORDER = ("tls12only", "intermediate", "modern")
#
# What a new profile starts as when nothing is copied: the policy every
# general-purpose listener is recommended, so narrowing it is all that is left.
#
STARTING_POINT = "intermediate"


def label(name: str) -> str:
    """What a VIP's TLS choice is called: a built-in one by its versions, a profile by its name."""

    return BUILT_IN_LABELS.get(name, name)


def choices(profiles: Iterable[TlsProfile]) -> list[tuple[str, str]]:
    """The Network page's choice for one cluster: the built-in three, then its own in name order."""

    own = sorted(profile.name for profile in profiles)
    return [(name, label(name)) for name in CHOICE_ORDER] + [(name, name) for name in own]


def edit_href(cluster: str, name: str) -> str:
    return f"/settings/tls-profiles/{cluster}/{name}"


def copy_href(name: str) -> str:
    return f"{NEW}?from={name}"


@dataclass(frozen=True, slots=True)
class ClusterProfiles:
    """One cluster's profiles as the card and the forms read them."""

    cluster: str
    head: str
    #
    # What the next publish carries: the saved draft's, else the published.
    #
    profiles: tuple[TlsProfile, ...]
    published: Mapping[str, TlsProfile]
    saved: Any | None = None


def read_cluster(row: Any, saved: Any | None) -> ClusterProfiles:
    """A cluster's profiles from its settings reading and its saved draft, if any.

    Raises `ConfigError` when neither can be read: a page that went on
    without them would show, or save, a cluster without profiles.
    """

    published = cluster_settings.profiles_from_result(row.result)
    profiles = published
    if saved is not None:
        with contextlib.suppress(ConfigError):
            profiles = cluster_settings.load_document(saved.document.encode("utf-8")).tls_profiles
    return ClusterProfiles(
        cluster=row.cluster,
        head=str(row.result.get("head", "")),
        profiles=profiles,
        published={profile.name: profile for profile in published},
        saved=saved,
    )


def read_clusters(
    clusters: Iterable[str], rows: Iterable[Any], saved_for: Callable[[Any], Any | None]
) -> list[ClusterProfiles]:
    """Every listed cluster's profiles whose settings were read.

    A reading that cannot be read is left out rather than shown as a cluster
    without profiles; its own pages say why.
    """

    listed = set(clusters)
    read: list[ClusterProfiles] = []
    for row in rows:
        if row.cluster not in listed or row.outcome != "done":
            continue
        with contextlib.suppress(ConfigError):
            read.append(read_cluster(row, saved_for(row)))
    return read


def usage(network_rows: Iterable[Any]) -> dict[str, dict[str, list[str]]]:
    """Which VIPs name each TLS choice, by cluster, in the descriptions the page reads.

    Given the readings with each cluster's saved description over them, so a
    VIP moved to a profile in a change not yet published counts too.
    """

    used: dict[str, dict[str, list[str]]] = {}
    for row in network_rows:
        result = getattr(row, "result", None)
        vips = result.get("vips") if isinstance(result, Mapping) else None
        if not isinstance(vips, list):
            continue
        for vip in vips:
            if isinstance(vip, Mapping) and isinstance(vip.get("tls"), str):
                used.setdefault(row.cluster, {}).setdefault(vip["tls"], []).append(
                    str(vip.get("name", ""))
                )
    return used


@dataclass(frozen=True, slots=True)
class CardRow:
    name: str
    title: str
    built_in: bool
    cluster: str
    versions: str
    suites: str
    ciphers: str
    curves: str
    used_by: str
    pending: bool
    href: str
    action: str


def _counted(listed: Sequence[str], catalogue: Sequence[str], used: bool) -> str:
    return f"{len(listed)} of {len(catalogue)}" if used else "—"


def _row(profile: TlsProfile, *, cluster: str, used: int, pending: bool) -> CardRow:
    built_in = not cluster
    return CardRow(
        name=profile.name,
        title=label(profile.name),
        built_in=built_in,
        cluster=cluster,
        versions=VERSION_LABELS[profile.versions].removesuffix(" only").replace(" and ", ", "),
        suites=_counted(profile.tls13_suites, TLS_1_3_SUITE_NAMES, profile.speaks_tls13),
        ciphers=_counted(profile.tls12_ciphers, TLS_1_2_CIPHER_NAMES, profile.speaks_tls12),
        curves="Node default" if profile.curves is None else ", ".join(profile.curves),
        used_by=labels.counted(used, "VIP") if used else "",
        pending=pending,
        href=copy_href(profile.name) if built_in else edit_href(cluster, profile.name),
        action="Copy" if built_in else "Edit",
    )


def card_rows(
    clusters: Sequence[ClusterProfiles], used: Mapping[str, Mapping[str, Sequence[str]]]
) -> list[CardRow]:
    """The built-in three first, then every cluster's own, by name and then cluster."""

    rows = [
        _row(
            BUILT_IN_PROFILES[name],
            cluster="",
            used=sum(len(by_name.get(name, ())) for by_name in used.values()),
            pending=False,
        )
        for name in CARD_ORDER
    ]
    own = sorted(
        ((profile, entry) for entry in clusters for profile in entry.profiles),
        key=lambda pair: (pair[0].name, pair[1].cluster),
    )
    rows.extend(
        _row(
            profile,
            cluster=entry.cluster,
            used=len(used.get(entry.cluster, {}).get(profile.name, ())),
            pending=entry.published.get(profile.name) != profile,
        )
        for profile, entry in own
    )
    return rows


@dataclass(frozen=True, slots=True)
class Form:
    """What the profile's page shows and posts."""

    cluster: str = ""
    name: str = ""
    description: str = ""
    versions: str = "tls12-13"
    suites: tuple[str, ...] = TLS_1_3_SUITE_NAMES
    ciphers: tuple[str, ...] = TLS_1_2_CIPHER_NAMES
    curves_chosen: bool = False
    curves: tuple[str, ...] = CURVE_NAMES
    copied_from: str = ""


def form_of(profile: TlsProfile, cluster: str, *, copy: bool = False) -> Form:
    """A profile on its page; a copy starts without a name, from the original's lists.

    A list the versions do not use shows the catalogue ticked, greyed, so
    changing the versions back offers what the built-in one has.
    """

    return Form(
        cluster=cluster,
        name="" if copy else profile.name,
        description="" if copy else profile.description,
        versions=profile.versions,
        suites=profile.tls13_suites or TLS_1_3_SUITE_NAMES,
        ciphers=profile.tls12_ciphers or TLS_1_2_CIPHER_NAMES,
        curves_chosen=profile.curves is not None,
        curves=profile.curves or CURVE_NAMES,
        copied_from=label(profile.name) if copy else "",
    )


def posted_form(posted: Mapping[str, Any], *, cluster: str) -> Form:
    """The form as it was posted; only catalogue names are kept, in catalogue order."""

    def text(key: str, limit: int) -> str:
        value = posted.get(key, "")
        return value.strip()[:limit] if isinstance(value, str) else ""

    def ticked(key: str, catalogue: Sequence[str]) -> tuple[str, ...]:
        raw = posted.get(key, ())
        values = {raw} if isinstance(raw, str) else set(raw)
        return tuple(name for name in catalogue if name in values)

    versions = text("versions", 16)
    return Form(
        cluster=cluster,
        name=text("name", 64),
        description=text("description", MAX_DESCRIPTION + 1),
        versions=versions if versions in VERSIONS else "tls12-13",
        suites=ticked("suites", TLS_1_3_SUITE_NAMES),
        ciphers=ticked("ciphers", TLS_1_2_CIPHER_NAMES),
        curves_chosen=text("curves_mode", 8) == "chosen",
        curves=ticked("curves", CURVE_NAMES),
    )


#
# The parser's field names, said as the form says them.
#
_FIELDS = (
    (re.compile(r"^TLS profile '?[^ ]*'? must be"), "The name must be"),
    (
        re.compile(r"^TLS profile \S+ has the name of a built-in policy"),
        "That is the name of a built-in profile",
    ),
    (re.compile(r"^tls_profiles\.\S+\.tls13_suites"), "TLS 1.3 suites"),
    (re.compile(r"^tls_profiles\.\S+\.tls12_ciphers"), "TLS 1.2 ciphers"),
    (re.compile(r"^tls_profiles\.\S+\.curves"), "Curves"),
    (re.compile(r"^tls_profiles\.\S+\.description"), "The description"),
    (re.compile(r"^names more than"), "A cluster has at most"),
)


def sentence(message: str) -> str:
    text = message.removeprefix(f"{cluster_settings.LOCATION} ")
    for field, words in _FIELDS:
        text = field.sub(words, text, count=1)
    return text[:1].upper() + text[1:] + ("" if text.endswith(".") else ".")


def profile_from(form: Form) -> TlsProfile:
    """The profile the form describes, checked by the engine's parser.

    Raises `FormProblem` with what is wrong, in the form's words.
    """

    if not form.name:
        raise FormProblem("The profile needs a name.")
    floor, ceiling = VERSIONS[form.versions]
    entry: dict[str, object] = {"versions": form.versions}
    if form.description:
        entry["description"] = form.description
    if ceiling is None:
        if not form.suites:
            raise FormProblem("Tick at least one TLS 1.3 suite.")
        entry["tls13_suites"] = list(form.suites)
    if floor == "TLSv1.2":
        if not form.ciphers:
            raise FormProblem("Tick at least one TLS 1.2 cipher.")
        entry["tls12_ciphers"] = list(form.ciphers)
    if form.curves_chosen:
        if not form.curves:
            raise FormProblem("Tick at least one curve, or choose Node default.")
        entry["curves"] = list(form.curves)
    try:
        (profile,) = cluster_settings.load_mapping(
            {"tls_profiles": {form.name: entry}}
        ).tls_profiles
    except ConfigError as exc:
        raise FormProblem(sentence(str(exc))) from exc
    return profile


def with_profile(
    profiles: Sequence[TlsProfile], profile: TlsProfile, *, replacing: str | None
) -> tuple[TlsProfile, ...]:
    """The cluster's profiles with this one added, or put in the place of `replacing`."""

    others = [existing for existing in profiles if existing.name != replacing]
    if any(existing.name == profile.name for existing in others):
        raise FormProblem(f"This cluster already has a TLS profile called {profile.name}.")
    return tuple(sorted([*others, profile], key=lambda entry: entry.name))
