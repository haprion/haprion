"""Editing one proxy object against the cluster it is actually served on.

`preview` turns a filled-in form into the object the engine reads. This checks
that object against a real cluster: the VIPs, source addresses, groups and
certificates below are the ones the poller last read from the cluster being
edited, so the refusals a person meets here are the refusals a publish would
give them - a hostname another object already claims, a
certificate that does not answer for the name (B66), a balancing algorithm the
protocol has no use for.

What is deliberately not carried out of the engine is the cluster's *policy*:
what an unmatched hostname is answered with, the abuse brake's thresholds, the
resolver, the trusted proxies. Those live in the engine's own configuration,
which the web identities cannot read, and none of them changes whether an
object is valid. They are given the model's own defaults here and the generated
configuration is not shown, because a configuration that is right about
addresses and invented about policy is the kind of green answer that is worse
than none.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Annotated, Any

from haprion import crs, waf_scope
from haprion.cluster_settings import NOTHING as NO_SETTINGS
from haprion.cluster_settings import ClusterSettings
from haprion.config import AbuseProtection, ConfigError, UnknownHost, Vip
from haprion.digits import is_digits
from haprion.generate import GeneratorError, generate
from haprion.path_lists import Patterns
from haprion.proxy_model import (
    HTTP_METHODS,
    MAX_PATH_LIMITS,
    WAF_ENGINE_ERROR_DEFAULT,
    ModelError,
    load_proxy,
    load_written,
)
from haprion.reservations import NOTHING_RESERVED, Reservations
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from haprion_ui.advanced_dialog import MAX_TEXT, unread_certificates_problem
from haprion_ui.certificates import CertificateClusterView
from haprion_ui.network import NetworkClusterView
from haprion_ui.preview import (
    BALANCE_CHOICES,
    CHECK_TYPES,
    HEALTH_METHOD_CHOICES,
    MAX_RULES,
    QUERY_TYPES,
    Preview,
    Unexpressible,
    access_rules,
    form_from_document,
    named_addresses,
    path_limits,
    route_cards,
    saved_document,
    unchecked_countries,
    vip_sources,
)

#
# The policy the validation runs under, and it is not this cluster's. Every
# value here is one the engine's own model defaults to; none of them can make a
# valid object invalid or the reverse. They exist because `generate` needs a
# whole cluster to run at all.
#
VALIDATION_RESOLVERS = ""
VALIDATION_UNKNOWN_HOST = UnknownHost(status=404)
VALIDATION_ABUSE_PROTECTION = AbuseProtection(window="10s", max_requests=100, max_errors=20)
VALIDATION_TRUSTED_PROXIES: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class EditorCluster:
    """What the editor may offer, read from the cluster rather than invented.

    `certificate_sans` is carried beside the identifiers because coverage is
    checked against it. An editor that offered a certificate without knowing
    what it answers for would let somebody pick one the publish then refuses,
    which is the refusal arriving one screen too late.
    """

    cluster: str
    default_vip: str
    vips: Mapping[str, Vip]
    sources: Mapping[str, str]
    networks: Mapping[str, tuple[str, ...]]
    certificate_ids: tuple[str, ...]
    certificate_sans: Mapping[str, tuple[str, ...]]
    #
    # False where the poller has not read enough to judge an object against.
    # The editor still opens - a document is worth reading either way - but it
    # says so instead of validating against a cluster it half knows.
    #
    complete: bool
    #
    # The CA certificates a pool on this cluster may be verified against (B276).
    #
    authority_ids: tuple[str, ...] = ()
    #
    # False where a reading is missing: the list it gives is then empty for want
    # of it, not because the cluster carries none. The certificate listing gives
    # `certificate_ids`, the registry `authority_ids`.
    #
    certificates_read: bool = True
    authorities_read: bool = True
    #
    # What the handwritten layer keeps for itself (manual/reservations.yaml),
    # as the inventory last read it. A name or a port claimed there was valid
    # here and refused by the publish, holding back the cluster's whole list
    # (review 26-10-24, 15-07).
    #
    reservations: Reservations = NOTHING_RESERVED
    #
    # The blocklists under Settings (B500): groups an object may name under
    # Denied only, whose addresses are a file on the nodes. Every cluster
    # gets every list.
    #
    blocklists: tuple[str, ...] = ()
    #
    # The path lists under Settings (B527, B532), by name with their paths, as
    # the web saved them: what *Denied paths — lists* offers, and what the
    # check below generates with. A publish copies the lists the manager holds.
    #
    path_lists: Mapping[str, Patterns] = field(default_factory=dict)
    #
    # The cluster's settings as they stand (the saved draft, else the published
    # reading): the HTTP-01 challenge takes port 80 on its addresses, which an
    # object is refused for at the publish. None when they cannot be read.
    #
    settings: ClusterSettings = NO_SETTINGS

    @property
    def group_names(self) -> tuple[str, ...]:
        """Every name an object may give as a group somewhere: the network's and the lists'."""

        return (*self.networks, *self.blocklists)


def reservations_from_inventory(result: Mapping[str, object] | None) -> Reservations:
    """The inventory's `reservations`, back in the engine's own shape; none when unread."""

    listed = (result or {}).get("reservations")
    if not isinstance(listed, Mapping):
        return NOTHING_RESERVED
    hostnames = listed.get("hostnames")
    ports = listed.get("tcp_ports")
    listeners = listed.get("tcp_listeners")
    pairs: set[tuple[str, int]] = set()
    for entry in listeners if isinstance(listeners, list) else ():
        address, _, port = str(entry).rpartition(":")
        if address and is_digits(port):
            pairs.add((address, int(port)))
    return Reservations(
        hostnames=frozenset(
            name
            for name in (hostnames if isinstance(hostnames, list) else ())
            if isinstance(name, str)
        ),
        tcp_ports=frozenset(
            port
            for port in (ports if isinstance(ports, list) else ())
            if isinstance(port, int) and not isinstance(port, bool)
        ),
        tcp_listeners=frozenset(pairs),
    )


def editor_cluster(
    cluster: str,
    network: NetworkClusterView | None,
    certificates: CertificateClusterView | None,
    reservations: Reservations = NOTHING_RESERVED,
    blocklists: Iterable[str] = (),
    settings: ClusterSettings = NO_SETTINGS,
    path_lists: Mapping[str, Patterns] | None = None,
    authorities_read: bool = True,
) -> EditorCluster:
    """Assemble one cluster's real choices out of the cached readings."""

    vips = {
        view.name: Vip(
            name=view.name,
            address=view.address,
            source=view.source,
            tls_policy=view.tls_policy,
        )
        for view in (network.vips if network else ())
        if view.name
    }
    sources = {
        view.name: view.address for view in (network.named_sources if network else ()) if view.name
    }
    networks = {
        view.name: tuple(view.members) for view in (network.groups if network else ()) if view.name
    }
    usable = tuple(
        view for view in (certificates.certificates if certificates else ()) if view.usable
    )
    return EditorCluster(
        cluster=cluster,
        default_vip=network.default_vip if network else "",
        vips=vips,
        sources=sources,
        networks=networks,
        certificate_ids=tuple(sorted(view.identifier for view in usable)),
        certificate_sans={view.identifier: tuple(view.sans) for view in usable},
        complete=bool(vips) and network is not None and not network.stale,
        authority_ids=tuple(sorted(certificates.authorities)) if certificates else (),
        certificates_read=certificates is not None and certificates.read,
        authorities_read=authorities_read,
        reservations=reservations,
        blocklists=tuple(sorted(blocklists)),
        settings=settings,
        path_lists=dict(sorted((path_lists or {}).items())),
    )


def choices(cluster: EditorCluster) -> dict[str, object]:
    """The same shape `preview.choices` returns, from real values."""

    return {
        "vips": named_addresses(cluster.vips),
        "vip_sources": vip_sources(cluster.vips),
        "default_vip": cluster.default_vip,
        "default_vip_address": (
            cluster.vips[cluster.default_vip].address if cluster.default_vip in cluster.vips else ""
        ),
        "certificates": list(cluster.certificate_ids),
        #
        # The names each answers for, so the form can say which certificate
        # goes with the hostnames before the check does (26-12-27).
        #
        "certificate_names": {
            name: " ".join(sans) for name, sans in cluster.certificate_sans.items()
        },
        "authorities": list(cluster.authority_ids),
        "sources": named_addresses(cluster.sources),
        "networks": sorted(cluster.networks),
        "blocklists": list(cluster.blocklists),
        "path_lists": sorted(cluster.path_lists),
        "balances": BALANCE_CHOICES,
        "health_types": CHECK_TYPES,
        "query_types": QUERY_TYPES,
        "health_methods": HEALTH_METHOD_CHOICES,
        "methods": sorted(HTTP_METHODS, key=METHOD_ORDER.index),
    }


def refused_routes(exc: ValueError, name: str) -> tuple[int, ...] | None:
    """The route cards of `name` a refusal is about, where the engine said (review 26-12-12, K2).

    None where it said nothing, so the form reads the sentence as before; empty
    where it is about another object's route - a loop that starts in a
    neighbour - which is no card on this page.
    """

    if not isinstance(exc, ConfigError) or not exc.routes:
        return None
    return exc.routes if exc.subject == name else ()


def check(
    form: Mapping[str, object],
    cluster: EditorCluster,
    *,
    others: Iterable[tuple[str, str]] = (),
    stored: str | None = None,
    stored_name: str | None = None,
) -> Preview:
    """The document this form produces, and the first thing wrong with it.

    `stored` is the object as it is stored, which a new WAF exception on a part
    of the request its rule does not read is told from one it already had, under
    `stored_name` where a rename means that is not the form's name (B606).

    `others` are the cluster's remaining objects as `(name, document)`, passed
    through the generator alongside this one. Without them the refusals that
    are about an object's *neighbours* - a hostname another site already
    claims, two objects on one port - cannot be raised at all, and those are
    precisely the ones a person cannot check by reading their own screen.

    An unreadable neighbour is skipped rather than refused. It is somebody
    else's problem, already reported on its own page, and letting it block this
    edit would make one bad object freeze the editor for the whole cluster.
    """

    try:
        document = saved_document(dict(form))
    except ValueError as exc:
        return Preview(
            problem=str(exc),
            about_the_object=True,
            problem_routes=refused_routes(exc, str(form.get("name", "") or "").strip()),
        )

    return check_document(
        str(form.get("name", "") or "").strip(),
        document,
        cluster,
        others=others,
        stored=stored,
        stored_name=stored_name,
    )


def check_document(
    name: str,
    document: str,
    cluster: EditorCluster,
    *,
    others: Iterable[tuple[str, str]] = (),
    stored: str | None = None,
    stored_name: str | None = None,
) -> Preview:
    """`check` for a document already written: the form's, or one handed over whole (the API's)."""

    try:
        #
        # What the form saves is held to what may be written; the neighbours
        # below are read as they are stored (review 26-10-24, 15-06).
        #
        edited = load_written(name, document.encode())
    except ModelError as exc:
        return Preview(
            document=document,
            problem=str(exc),
            about_the_object=True,
            problem_routes=refused_routes(exc, name),
        )
    #
    # A new exception on a part of the request its rule does not read lets
    # nothing through (B605): said as `haprion-objects apply` says it.
    #
    if refused := waf_scope.unread_new_in(
        name, document, stored, crs.installed_reads(), before_name=stored_name
    ):
        return Preview(
            document=document, problem=waf_scope.said_together(refused), about_the_object=True
        )

    neighbours = []
    for other_name, other_document in others:
        if other_name == name:
            continue
        try:
            neighbours.append(load_proxy(other_name, other_document.encode()))
        except ModelError:
            continue

    #
    # The path lists are Settings', not the cluster's: known whether or not the
    # cluster's network is, so a list that is not there is said either way
    # (B527), in the generator's words.
    #
    missing = [
        listed
        for listed in (edited.deny_paths.lists if edited.deny_paths is not None else ())
        if listed not in cluster.path_lists
    ]
    if missing:
        return Preview(
            document=document,
            problem=(
                f"{name}.deny_paths.lists names the path list {missing[0]}, which does not "
                "exist; add it under Settings → Path lists"
            ),
            about_the_object=True,
        )

    if not cluster.complete:
        return Preview(document=document)

    unread = unread_certificates_problem(
        edited,
        listeners_read=cluster.certificates_read,
        authorities_read=cluster.authorities_read,
    )
    if unread:
        return Preview(document=document, unchecked=unread)

    try:
        files = generate(
            [edited, *neighbours],
            vips=cluster.vips,
            default_vip=cluster.default_vip,
            certificates=cluster.certificate_ids,
            authorities=cluster.authority_ids,
            resolvers=VALIDATION_RESOLVERS,
            networks=cluster.networks,
            sources=cluster.sources,
            unknown_host=VALIDATION_UNKNOWN_HOST,
            trusted_proxies=VALIDATION_TRUSTED_PROXIES,
            abuse_protection=VALIDATION_ABUSE_PROTECTION,
            certificate_sans=cluster.certificate_sans,
            countries=unchecked_countries([edited, *neighbours]),
            reservations=cluster.reservations,
            blocklists=cluster.blocklists,
            path_lists=cluster.path_lists,
            #
            # The settings that bear on an object, the HTTP-01 challenge's port
            # among them. Not the exporter and the shared counters: they listen
            # on the nodes' own addresses, which the publish looks up and the
            # form has no business asking DNS for - with them, every check on
            # such a cluster failed for want of the addresses (26-11-15).
            #
            settings=replace(cluster.settings, metrics=None, peers=None),
        ).configuration
    except GeneratorError as exc:
        return Preview(
            document=document, problem=str(exc), problem_routes=refused_routes(exc, name)
        )
    return Preview(document=document, files=files, beside_others=True)


def unchanged(document: str, stored: str | None) -> bool:
    """Whether this edit says the same as what is already stored.

    Compared as text after the same serialiser has written both, so a reordered
    key or a requoted value does not read as a change. A draft that carries no
    change is not saved: an empty edit sitting in the table is indistinguishable
    from an intention, and the object page would report work in progress that
    nobody is doing.
    """

    if stored is None:
        return False
    return document.strip() == stored.strip()


def fingerprint(stored: str | None) -> str:
    """The stored object as a page showed it, to tell on submit whether it moved since.

    A draft's revision says whether the *draft* changed; nothing said whether
    the stored object did. With no draft, a tab opened before somebody else's
    publish submitted the old fields against the new commit, and the publish
    wrote the other person's change away (review 2026-10-04, CR-01). Empty for
    an object that is not stored.
    """

    if stored is None:
        return ""
    return hashlib.sha256(stored.strip().encode("utf-8")).hexdigest()


#
# Each field of the form by the words the form gives it, for what moved under a
# draft (0080). Every field is named here - a test holds this to `DEFAULTS` -
# because a field left out would be a change the page did not mention.
# The rule fields are one line, `Rules`; `rule_index` is the form's own
# bookkeeping and never differs on its own.
#
FIELD_LABELS: dict[str, str] = {
    "name": "Name",
    "hostnames": "Hostnames",
    "description": "Description",
    "protocol": "Protocol",
    "tcp_port": "Port",
    "vip": "VIP",
    "source": "Source",
    "certificate": "Certificate",
    "redirect_http": "Redirect HTTP to HTTPS",
    "hsts": "HSTS",
    "hsts_max_age": "HSTS lifetime",
    "hsts_subdomains": "HSTS for subdomains",
    "backend": "Backend name",
    "balance": "Balancing",
    "balance_key": "Balancing key",
    "cookie": "Session cookie",
    "servers": "Servers",
    "health_type": "Health check",
    "health_path": "Health check path",
    "health_host": "Health check host header",
    "health_port": "Health check port",
    "health_expect_status": "Expected status",
    "health_expect_body": "Expected body",
    "health_method": "Health check method",
    "health_send": "Health check send",
    "health_expect": "Health check expect",
    "health_helo": "Health check HELO name",
    "health_query_name": "Query name",
    "health_query_type": "Query type",
    "health_must_resolve": "Also fail on NXDOMAIN and REFUSED",
    "health_over_tcp": "Also check over TCP",
    "health_interval": "Check interval",
    "health_fast_interval": "Fast interval",
    "health_down_interval": "Down interval",
    "health_rise": "Checks to rise",
    "health_fall": "Checks to fall",
    "backend_tls": "TLS to the servers",
    "backend_tls_policy": "Server TLS policy",
    "backend_tls_ca": "Server CA",
    "proxy_protocol": "PROXY protocol",
    "backend_http_version": "Protocol to the servers",
    "listen_tls_policy": "TLS policy",
    "max_connections": "Connections per server",
    "server_timeout": "Server timeout",
    "slow_start": "Slow start",
    "allow_from": "Reachable from — groups",
    "allow_ranges": "Reachable from — addresses",
    "rate_limit": "Rate limit",
    "rate_window": "Rate window",
    "block_requests": "Block on deny rules",
    "block_errors": "Block on errors",
    "block_connections": "Block on new connections",
    "block_window": "Block window",
    "block_for": "Block for",
    "block_status": "Blocked answer",
    "block_exempt_from": "Never blocked — groups",
    "block_exempt_ranges": "Never blocked — addresses",
    "deny_from": "Denied — groups",
    "deny_ranges": "Denied — addresses",
    "deny_mode": "Denied — mode",
    "deny_path_lists": "Denied paths — lists",
    "deny_paths": "Denied paths — paths",
    "deny_paths_mode": "Denied paths — mode",
    "deny_paths_block_for": "Denied paths — block for",
    "max_request_body": "Max request body",
    "max_path_length": "Max path length",
    "max_query_length": "Max query length",
    "rule_index": "Rules",
    "rule_name": "Rules",
    "rule_mode": "Rules",
    "rule_block_for": "Rules",
    "rule_path": "Rules",
    "rule_match": "Rules",
    "rule_query": "Rules",
    "rule_header": "Rules",
    "rule_header_match": "Rules",
    "rule_header_value": "Rules",
    "rule_source": "Rules",
    "rule_methods": "Rules",
    "rule_negate": "Rules",
    "limit_path": "Path limits",
    "limit_match": "Path limits",
    "limit_requests": "Path limits",
    "limit_window": "Path limits",
    "maintenance": "Maintenance page",
    "maintenance_message": "Maintenance message",
    "maintenance_through_from": "Let through — groups",
    "maintenance_through_ranges": "Let through — addresses",
    "unavailable_message": "Unavailable message",
    "request_headers": "Request headers",
    "response_headers": "Response headers",
    "route_path": "Routes",
    "route_match": "Routes",
    "route_to": "Routes",
    "route_server": "Routes",
    "default_server": "Routes",
    "default_to": "Routes",
    "default_location": "Routes",
    "default_status": "Routes",
    "route_location": "Routes",
    "route_status": "Routes",
    "route_keep": "Routes",
    "default_keep": "Routes",
    "pools": "Backends",
    "advanced": "Advanced config",
    "handwritten_pool": "Handwritten pool",
    "waf_patching": "Virtual patching",
    "waf_patch_exceptions": "Virtual patching exceptions",
    "waf_mode": "CRS",
    "waf_engine_error": "WAF engine not answering",
    "waf_paranoia": "CRS strictness level",
    "waf_observe": "CRS observe level",
    "waf_application": "CRS application exceptions",
    "waf_exceptions": "CRS exceptions",
    "waf_large_bodies": "WAF large bodies",
    "waf_log_only_from": "Log only from — groups",
    "waf_log_only_ranges": "Log only from — addresses",
}
RULES = "Rules"
LIMITS = "Path limits"
ROUTES = "Routes"
POOLS = "Backends"
#
# The fields that are rows of one list, each named once by what tells its rows
# apart: a rule by its name, a limit by its path.
#
LISTED = {RULES: "rule_name", LIMITS: "limit_path", ROUTES: "route_path"}


@dataclass(frozen=True, slots=True)
class Moved:
    """One field of an object as a draft was written against it, and as it is published now."""

    label: str
    before: str
    after: str


def _shown(value: object) -> str:
    if isinstance(value, bool):
        return "On" if value else "Off"
    if isinstance(value, (list, tuple)):
        parts = [_shown(item) for item in value]
        return ", ".join(part for part in parts if part != "—") or "—"
    text = ", ".join(line.strip() for line in str(value).splitlines() if line.strip())
    return text or "—"


def moved_sentence(name: str, stage: str, base: int | None, current: int | None) -> str:
    """That a publish changed the object under a draft or a saved change, wherever it is said."""

    work = "these changes were" if stage == "saved" else "this draft was"
    versions = f" (v{base} → v{current})" if base and current else ""
    return f"{name} was changed by a publish after {work} saved{versions}"


def moved(before: str, after: str, *, networks: Collection[str] = ()) -> tuple[Moved, ...]:
    """What changed in the published object between a draft's base and now, field by field.

    `before` and `after` are documents, empty where nothing of that name was
    published. A difference the form cannot express is still a difference,
    and says so rather than going unmentioned.
    """

    if before.strip() == after.strip():
        return ()
    if not before.strip():
        return (Moved("Object", "Not published", "Published"),)
    if not after.strip():
        return (Moved("Object", "Published", "Removed"),)
    try:
        old = form_from_document(before, networks=networks)
        new = form_from_document(after, networks=networks)
    except Unexpressible:
        return (Moved("Settings the form does not show", "", "Changed"),)
    lines: list[Moved] = []
    for key, label in FIELD_LABELS.items():
        if label in LISTED or label == POOLS:
            continue
        if old.get(key) != new.get(key):
            lines.append(Moved(label, _shown(old.get(key)), _shown(new.get(key))))
    for listed, named in LISTED.items():
        keys = [key for key, label in FIELD_LABELS.items() if label == listed]
        if any(old.get(key) != new.get(key) for key in keys):
            lines.append(Moved(listed, _shown(old.get(named)), _shown(new.get(named))))
    #
    # The pools after the first (B578), each a mapping of its fields: named by
    # their backends, as a rule is by its name.
    #
    if old.get("pools") != new.get("pools"):
        lines.append(Moved(POOLS, _shown(_pool_names(old)), _shown(_pool_names(new))))
    return tuple(lines) or (Moved("Settings the form does not show", "", "Changed"),)


def _pool_names(form: Mapping[str, object]) -> list[str]:
    pools = form.get("pools", ())
    return [
        str(pool.get("backend", "") or "")
        for pool in (pools if isinstance(pools, (list, tuple)) else ())
        if isinstance(pool, Mapping)
    ]


def sequence(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(value for value in values if value)


#
# The form as one declaration instead of thirty parameters on every route that
# takes it. The bounds are part of it: a field without one is a field somebody
# can post a megabyte into, and the limit belongs beside the name it applies to
# rather than in a list a second route has to be kept in step with.
#
# Checkboxes are booleans here. A browser omits an unchecked box entirely, so
# the default is what makes it false; the alternative - a string compared to
# "on" - is the same rule written out by hand at every use.
#
#
# How the form lists the methods: the common ones first, as people read them.
# The set is the engine's (`HTTP_METHODS`); a method missing here fails the
# sort, so the two cannot drift apart unnoticed.
#
METHOD_ORDER = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE")


#
# What a free-text field may hold: a guard against an absurd post and nothing
# more. What an object may say is the engine's to judge, as it judges a file
# applied from the command line. Tighter limits here let the editor open an
# object written there - ninety hostnames - and then refuse to save it, even
# for a change somewhere else (review 26-10-24, 15-08).
#
FORM_TEXT = 64 * 1024


RuleList = Annotated[
    list[Annotated[str, StringConstraints(max_length=64)]], Field(max_length=MAX_RULES)
]
LimitList = Annotated[
    list[Annotated[str, StringConstraints(max_length=64)]], Field(max_length=MAX_PATH_LIMITS)
]


class PoolFields(BaseModel):
    """One pool's fields: the first pool's on the form, and each further pool's (B578).

    One definition of what a pool's fields may hold, so a second pool cannot be
    held to other limits than the first. `ObjectForm` takes the first pool's
    under their plain names; a further pool posts the same names as
    `pool-<n>-<name>` and is read into `ExtraPool`.
    """

    model_config = ConfigDict(extra="ignore")

    balance: Annotated[str, StringConstraints(max_length=16)] = "roundrobin"
    balance_key: Annotated[str, StringConstraints(max_length=64)] = ""
    cookie: Annotated[str, StringConstraints(max_length=32)] = ""
    backend: Annotated[str, StringConstraints(max_length=64)] = ""
    servers: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    health_type: Annotated[str, StringConstraints(max_length=16)] = "disabled"
    health_path: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    health_host: Annotated[str, StringConstraints(max_length=255)] = ""
    health_port: Annotated[str, StringConstraints(max_length=8)] = ""
    health_interval: Annotated[str, StringConstraints(max_length=8)] = ""
    health_fast_interval: Annotated[str, StringConstraints(max_length=8)] = ""
    health_down_interval: Annotated[str, StringConstraints(max_length=8)] = ""
    health_rise: Annotated[str, StringConstraints(max_length=2)] = ""
    health_fall: Annotated[str, StringConstraints(max_length=2)] = ""
    #
    # The rest of the model's health check, so the form can express every one it
    # allows rather than most of them. An object using a field the form lacked
    # was refused outright - honestly, but with nothing to do about it except
    # edit the file by hand.
    #
    #
    # A status or a range, `200-499` (7-3): three characters held a status
    # only, and a range read back from a document could not be sent again.
    #
    health_expect_status: Annotated[str, StringConstraints(max_length=7)] = ""
    health_expect_body: Annotated[str, StringConstraints(max_length=255)] = ""
    health_method: Annotated[str, StringConstraints(max_length=8)] = ""
    health_send: Annotated[str, StringConstraints(max_length=255)] = ""
    health_expect: Annotated[str, StringConstraints(max_length=255)] = ""
    health_helo: Annotated[str, StringConstraints(max_length=255)] = ""
    health_query_name: Annotated[str, StringConstraints(max_length=254)] = ""
    health_query_type: Annotated[str, StringConstraints(max_length=8)] = ""
    health_must_resolve: bool = False
    health_over_tcp: bool = False
    backend_tls: Annotated[str, StringConstraints(max_length=16)] = ""
    backend_tls_policy: Annotated[str, StringConstraints(max_length=16)] = ""
    """How old a handshake to this backend may be. Empty means the default.

    Empty rather than the name itself, so a form that has never been touched
    and an object that never named one write the same document. What "the
    default" is belongs in one place, and that place is `tls_policy`.
    """
    backend_tls_ca: Annotated[str, StringConstraints(max_length=255)] = ""
    backend_http_version: Annotated[str, StringConstraints(max_length=8)] = ""
    """`2` for HTTP/2 to the servers (B517 p. 14); empty is HTTP/1.1, which is not written."""
    max_connections: Annotated[str, StringConstraints(max_length=8)] = ""
    server_timeout: Annotated[str, StringConstraints(max_length=8)] = ""
    slow_start: Annotated[str, StringConstraints(max_length=8)] = ""


class ExtraPool(PoolFields):
    """A pool after the first, as its `pool-<n>-…` fields posted it.

    Unknown names are refused rather than dropped: a field this form does not
    draw for a further pool is one somebody wrote by hand, and keeping quiet
    about it would save a pool without it.
    """

    model_config = ConfigDict(extra="forbid")

    key: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,2}$")]
    """Where the pool's fields sit on the page: `n` in `pool-<n>-…`. Fixed while
    the page is open, and what a route's *Goes to* posts, so renaming a pool
    moves no route. Not stored."""


#
# The pools and routes the form shows (B578): a guard against an absurd post,
# not a rule about objects. The model has no such limit; an object past it is
# one the form cannot open, and the round trip says so.
#
MAX_EXTRA_POOLS = 31
MAX_ROUTES = 64
POOL_FIELD = re.compile(r"^pool-([1-9][0-9]{0,2})-([a-z_]+)$")
RouteList = Annotated[
    list[Annotated[str, StringConstraints(max_length=FORM_TEXT)]], Field(max_length=MAX_ROUTES)
]


class ObjectForm(PoolFields):
    model_config = ConfigDict(extra="ignore")

    name: Annotated[str, StringConstraints(max_length=64)] = ""
    description: Annotated[str, StringConstraints(max_length=200)] = ""
    hostnames: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    protocol: Annotated[str, StringConstraints(max_length=8)] = "https"
    tcp_port: Annotated[str, StringConstraints(max_length=5)] = ""
    vip: Annotated[str, StringConstraints(max_length=64)] = ""
    source: Annotated[str, StringConstraints(max_length=64)] = ""
    certificate: Annotated[str, StringConstraints(max_length=255)] = ""
    redirect_http: bool = False
    hsts: bool = False
    hsts_max_age: Annotated[str, StringConstraints(max_length=16)] = ""
    hsts_subdomains: bool = False
    listen_tls_policy: Annotated[str, StringConstraints(max_length=16)] = ""
    """Terms this site's own certificate is held to, overriding its VIP's.

    Empty means the VIP decides, which is the normal case and what every object
    written before this field existed says.
    """

    proxy_protocol: bool = False
    allow_from: list[Annotated[str, StringConstraints(max_length=64)]] = Field(default_factory=list)
    allow_ranges: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    rate_limit: Annotated[str, StringConstraints(max_length=8)] = ""
    rate_window: Annotated[str, StringConstraints(max_length=8)] = ""
    #
    # Dynamic blocking (B271). The window, the time and the answer come filled
    # in from `preview.DEFAULTS`; a trigger is what turns it on.
    #
    block_requests: Annotated[str, StringConstraints(max_length=8)] = ""
    block_errors: Annotated[str, StringConstraints(max_length=8)] = ""
    block_connections: Annotated[str, StringConstraints(max_length=8)] = ""
    block_window: Annotated[str, StringConstraints(max_length=8)] = ""
    block_for: Annotated[str, StringConstraints(max_length=8)] = ""
    block_status: Annotated[str, StringConstraints(max_length=3)] = ""
    block_exempt_from: list[Annotated[str, StringConstraints(max_length=64)]] = Field(
        default_factory=list
    )
    block_exempt_ranges: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    #
    # Access rules (Fas 21, B227). A rule is a row of parallel lists, one entry
    # per rule in page order; the boxes a browser leaves out when unticked
    # carry their row's index instead - `2:POST`, `2` - so a missing box
    # cannot shift the next row's ticks onto this one.
    #
    deny_from: list[Annotated[str, StringConstraints(max_length=64)]] = Field(default_factory=list)
    deny_ranges: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    deny_mode: Annotated[str, StringConstraints(max_length=8)] = "log"
    deny_path_lists: list[Annotated[str, StringConstraints(max_length=64)]] = Field(
        default_factory=list
    )
    deny_paths: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    deny_paths_mode: Annotated[str, StringConstraints(max_length=8)] = "log"
    deny_paths_block_for: Annotated[str, StringConstraints(max_length=8)] = ""
    max_request_body: Annotated[str, StringConstraints(max_length=16)] = ""
    max_path_length: Annotated[str, StringConstraints(max_length=16)] = ""
    max_query_length: Annotated[str, StringConstraints(max_length=16)] = ""
    rule_index: RuleList = Field(default_factory=list)
    rule_name: RuleList = Field(default_factory=list)
    rule_mode: RuleList = Field(default_factory=list)
    rule_block_for: RuleList = Field(default_factory=list)
    rule_path: Annotated[
        list[Annotated[str, StringConstraints(max_length=FORM_TEXT)]], Field(max_length=MAX_RULES)
    ] = Field(default_factory=list)
    rule_query: Annotated[
        list[Annotated[str, StringConstraints(max_length=FORM_TEXT)]], Field(max_length=MAX_RULES)
    ] = Field(default_factory=list)
    rule_match: RuleList = Field(default_factory=list)
    rule_header: RuleList = Field(default_factory=list)
    rule_header_match: RuleList = Field(default_factory=list)
    rule_header_value: Annotated[
        list[Annotated[str, StringConstraints(max_length=255)]], Field(max_length=MAX_RULES)
    ] = Field(default_factory=list)
    rule_source: Annotated[
        list[Annotated[str, StringConstraints(max_length=FORM_TEXT)]], Field(max_length=MAX_RULES)
    ] = Field(default_factory=list)
    rule_methods: Annotated[
        list[Annotated[str, StringConstraints(max_length=16)]], Field(max_length=MAX_RULES * 9)
    ] = Field(default_factory=list)
    rule_negate: RuleList = Field(default_factory=list)
    #
    # Path limits (B520): four parallel lists, one entry per limit in page order.
    #
    limit_path: Annotated[
        list[Annotated[str, StringConstraints(max_length=FORM_TEXT)]],
        Field(max_length=MAX_PATH_LIMITS),
    ] = Field(default_factory=list)
    limit_match: LimitList = Field(default_factory=list)
    limit_requests: LimitList = Field(default_factory=list)
    limit_window: LimitList = Field(default_factory=list)
    maintenance: bool = False
    maintenance_message: Annotated[str, StringConstraints(max_length=200)] = ""
    maintenance_through_from: list[Annotated[str, StringConstraints(max_length=64)]] = Field(
        default_factory=list
    )
    maintenance_through_ranges: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    unavailable_message: Annotated[str, StringConstraints(max_length=200)] = ""
    request_headers: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    response_headers: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    #
    # Routes (B578): a card per route, seven parallel lists in page order. A
    # greyed field is `readonly` and still posts, so the lists stay in step.
    # `route_to` is `pool:<key>` (`pool:0` the first pool) or `redirect`.
    # `route_server` is what the matched path becomes at the server (B583), and
    # `default_server` the same for `/` everything else, which may instead
    # redirect (B584): `default_to` is `pool:0` or `redirect`.
    #
    route_path: RouteList = Field(default_factory=list)
    route_match: RouteList = Field(default_factory=list)
    route_to: RouteList = Field(default_factory=list)
    route_server: RouteList = Field(default_factory=list)
    default_server: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    default_to: Annotated[str, StringConstraints(max_length=16)] = "pool:0"
    default_location: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    default_status: Annotated[str, StringConstraints(max_length=8)] = "301"
    default_keep: bool = False
    route_location: RouteList = Field(default_factory=list)
    route_status: RouteList = Field(default_factory=list)
    route_keep: RouteList = Field(default_factory=list)
    pools: Annotated[list[ExtraPool], Field(max_length=MAX_EXTRA_POOLS)] = Field(
        default_factory=list
    )
    #
    # Carried through unchanged (Fas 17): edited in the object's own dialog, not
    # here. Bounded well inside the draft's own limit.
    #
    advanced: Annotated[str, StringConstraints(max_length=MAX_TEXT)] = ""
    handwritten_pool: bool = False
    #
    # The WAF engine (Fas 21, B234). The exceptions are made on the WAF page and
    # carried here as JSON; the engine reads them again on every save.
    #
    waf_mode: Annotated[str, StringConstraints(max_length=8)] = "off"
    waf_engine_error: Annotated[str, StringConstraints(max_length=8)] = WAF_ENGINE_ERROR_DEFAULT
    waf_paranoia: Annotated[str, StringConstraints(max_length=1)] = "1"
    waf_observe: Annotated[str, StringConstraints(max_length=1)] = ""
    waf_application: Annotated[str, StringConstraints(max_length=32)] = ""
    waf_exceptions: Annotated[str, StringConstraints(max_length=MAX_TEXT)] = ""
    waf_large_bodies: Annotated[str, StringConstraints(max_length=MAX_TEXT)] = ""
    waf_log_only_from: list[Annotated[str, StringConstraints(max_length=64)]] = Field(
        default_factory=list
    )
    waf_log_only_ranges: Annotated[str, StringConstraints(max_length=FORM_TEXT)] = ""
    waf_patching: Annotated[str, StringConstraints(max_length=8)] = "off"
    waf_patch_exceptions: Annotated[str, StringConstraints(max_length=MAX_TEXT)] = ""

    #
    # The three fields that are about the submission rather than about the
    # object. They live here because FastAPI flattens a form model into the
    # posted fields only when it is the whole body - a second form parameter
    # beside it makes every field nest under a name no browser sends.
    #
    action: Annotated[str, StringConstraints(max_length=16)] = "check"
    #
    # The editor's Remove on one WAF exception: its place in `waf_exceptions`,
    # or in `waf_patch_exceptions` after a `p` (B628).
    # The page is drawn again without it, unsaved, as any other change here.
    #
    drop_exception: Annotated[str, StringConstraints(max_length=5)] = ""
    #
    # The revisions the page was opened with: the object's draft, and its saved
    # change (B257) - each empty where the object has none.
    #
    expected_revision: Annotated[str, StringConstraints(max_length=16)] = ""
    saved_revision: Annotated[str, StringConstraints(max_length=16)] = ""
    #
    # The stored object as the page showed it, by `fingerprint` (CR-01).
    #
    object_fingerprint: Annotated[str, StringConstraints(max_length=64)] = ""
    csrf_token: Annotated[str, StringConstraints(max_length=128)] = ""

    @model_validator(mode="before")
    @classmethod
    def _gather_pools(cls, data: Any) -> Any:
        """`pool-<n>-<name>` as posted, gathered into `pools` in `n` order.

        A name under `pool-` that is not a pool field reaches `ExtraPool` and
        is refused there, not dropped.
        """

        if not isinstance(data, Mapping) or "pools" in data:
            return data
        gathered: dict[int, dict[str, Any]] = {}
        rest: dict[str, Any] = {}
        for name, value in data.items():
            found = POOL_FIELD.fullmatch(str(name))
            if found is None:
                if str(name).startswith("pool-"):
                    raise ValueError(f"{name} is not a field of a pool")
                rest[name] = value
                continue
            pool = gathered.setdefault(int(found.group(1)), {"key": found.group(1)})
            pool[found.group(2)] = value
        rest["pools"] = [gathered[key] for key in sorted(gathered)]
        return rest

    def fields(self) -> dict[str, object]:
        """What `build_document` and the template both read.

        `allow_from` keeps the empty option out. The form offers "Everywhere" as
        a value of its own so the list is never blank on screen; it means no
        restriction, and a document that wrote it down would restrict the object
        to a group with no name.
        """

        values = self.model_dump()
        for key in (
            "action",
            "expected_revision",
            "saved_revision",
            "object_fingerprint",
            "csrf_token",
        ):
            values.pop(key)
        values["allow_from"] = tuple(entry for entry in self.allow_from if entry)
        values["deny_from"] = tuple(entry for entry in self.deny_from if entry)
        values["deny_path_lists"] = tuple(entry for entry in self.deny_path_lists if entry)
        values["block_exempt_from"] = tuple(entry for entry in self.block_exempt_from if entry)
        values["maintenance_through_from"] = tuple(
            entry for entry in self.maintenance_through_from if entry
        )
        values["waf_log_only_from"] = tuple(entry for entry in self.waf_log_only_from if entry)
        values["deny_rules"] = access_rules(values)
        values["path_limits"] = path_limits(values)
        values["routes"] = route_cards(values)
        return values
