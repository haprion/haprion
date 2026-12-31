"""Turn a filled-in form into a proxy object, and that object into configuration.

This is the page where somebody can see what the generator does before any of
it is published. Nothing here writes anything: it builds the YAML document an
object would be stored as, runs it through the engine's own parser, and shows
both that document and the HAProxy configuration it produces.

The form does not build a `Proxy` directly. It writes the same YAML the
application will one day store under `managed/proxies/`, and hands it to
`load_proxy` - the parser the command line uses. A form that constructed the
object itself would be a second interpretation of the schema, and the two would
drift in the direction nobody notices: the interface would accept something the
engine refuses, or refuse something it accepts, and the difference would show up
during a publish rather than here.
"""

from __future__ import annotations

import contextlib
import json
import re
from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from haprion import dnsdist_config, geo, resolve_socket
from haprion.advanced import normalise as normalise_advanced
from haprion.config import (
    DEFAULT_ABUSE_WINDOW,
    AbuseProtection,
    Cluster,
    ConfigError,
    Node,
    UnknownHost,
    Vip,
)
from haprion.digits import is_digits
from haprion.generate import countries_named
from haprion.proxy_model import (
    BALANCE,
    DEFAULT_BLOCK_STATUS,
    DEFAULT_HEALTH_METHOD,
    DEFAULT_RULE_BLOCK_FOR,
    DNS_BALANCE,
    DNS_QUERY_TYPES,
    HEADER_MATCHES,
    HEALTH_METHODS,
    HEALTH_TYPES,
    MAX_DENY_RULES,
    OWN_PORT,
    STATUS_RANGE,
    SYSLOG_BALANCE,
    WAF_ENGINE_ERROR_DEFAULT,
    ModelError,
    Proxy,
    ascii_hostname,
    dump_document,
    pool_written_by_hand,
    read_document,
    waf_counter_numbers,
)
from haprion.tls_policy import DEFAULT_BACKEND_POLICY

#
# A documented example cluster. No page renders against it any more.
#
# It existed because the application identities cannot read the engine's
# configuration, so the preview page had no real VIP names, certificate IDs or
# network names to offer. The editor solved that from the other end - it reads
# the poller's cache and generates against the cluster's actual addresses - and
# the preview page was removed once it did (B73).
#
# What is left is a test fixture, and it is kept because it is a good one: it
# lets the form's whole path, filled-in fields to stored document to generated
# configuration, be exercised without standing up a cluster. The tests run it
# through the editor's own `check`, as an `EditorCluster`: a second generate
# call kept for them alone was one the editor could drift from unseen (review
# 26-10-24, 07-10).
#
# Every value below is from the repository's fictional set.
#
PREVIEW_CLUSTER = Cluster(
    cluster_id="alpha",
    display_name="Preview",
    vip="192.0.2.20",
    address_prefix=None,
    address_interface=None,
    vips={
        "internal": Vip(name="internal", address="192.0.2.20", source="192.0.2.25"),
        "dmz": Vip(name="dmz", address="198.51.100.20", source="198.51.100.25"),
    },
    default_vip="internal",
    resolvers="cluster-dns",
    sources={"outbound": "192.0.2.35"},
    networks={"office": ("198.51.100.0/24",), "vpn": ("203.0.113.0/24",)},
    unknown_host=UnknownHost(status=404),
    abuse_protection=AbuseProtection(window="10s", max_requests=100, max_errors=20),
    config_path=Path("/preview"),
    publish_path=Path("/preview"),
    node_path="preview",
    validation_certs=Path("/preview"),
    default_certificate="example.com",
    certificate_ids=("example.com", "example.net", "wildcard-example-com"),
    authority_ids=("example-root-ca",),
    trusted_proxy_cidrs=(),
    nodes=(Node(name="node-a", mgmt_host="node-a.example.com"),),
)

#
# What each of the example certificates answers for. A publish reads this from
# the certificates themselves; the page has no certificate directory, so the
# example cluster carries its own coverage - and picking a certificate that
# does not answer for the hostname is then refused here in the engine's words,
# exactly as it would be at publish time (B66).
#
# The wildcard is the one worth having in an example. `*.example.com` answers
# for `shop.example.com` and not for `a.b.example.com`, which is the mistake
# that looks right until a browser refuses.
#
PREVIEW_CERTIFICATE_SANS = {
    "example.com": ("example.com", "www.example.com"),
    "example.net": ("example.net", "www.example.net"),
    "wildcard-example-com": ("*.example.com", "example.com"),
}

#
# What the form starts with. A single site on the cluster's default address,
# one backend, one server - the shape most objects have, so the first thing
# somebody sees is the common case rather than an empty page.
#
#
# What a new object's first pool is offered (B349, review 2026-10-22, 7-3):
# without a check a server that is gone is sent its share until somebody
# notices. An http check of `/` that takes 200-499 proves the web server
# answers without a 401 or 404 there marking the pool down. Only on the page
# for a new object - a posted form missing the field is not a new pool, and a
# dns object refuses an http check - and the form's script carries the offer
# to another protocol and to TLS servers, leaving a check somebody chose alone.
#
NEW_POOL_CHECK = {"health_type": "http", "health_path": "/", "health_expect_status": "200-499"}

DEFAULTS = {
    "name": "app",
    #
    # Left empty so the placeholder shows. It names two hostnames, which is how
    # somebody learns the field takes more than one - and a prefilled value is
    # a value that can be saved by not being looked at.
    #
    "hostnames": "",
    #
    # What the object is for (26-10-10): nobody's default, so empty.
    #
    "description": "",
    "protocol": "https",
    "tcp_port": "",
    "vip": "",
    "source": "",
    "certificate": "",
    "redirect_http": True,
    "hsts": False,
    "hsts_max_age": "31536000",
    "hsts_subdomains": False,
    "backend": "",
    "balance": "roundrobin",
    "balance_key": "",
    "cookie": "",
    #
    # Empty for the reason the hostnames are (Fas 18, 26-10-16): the address is
    # the placeholder's, and an example saved unread points traffic nowhere.
    #
    "servers": "",
    #
    # No check until somebody asks for one, for a form that arrives without
    # the field. A new object's page is offered one (`NEW_POOL_CHECK`).
    #
    "health_type": "disabled",
    "health_path": "/",
    "health_host": "",
    "health_port": "",
    "health_expect_status": "",
    "health_expect_body": "",
    "health_method": "",
    "health_send": "",
    "health_expect": "",
    "health_helo": "",
    #
    # A dns check's question (Fas 19a B5). Empty means dnsdist's own,
    # `a.root-servers.net.` asked for A, which the engine writes when the
    # document says nothing.
    #
    "health_query_name": "",
    "health_query_type": "",
    "health_must_resolve": False,
    "health_over_tcp": True,
    "health_interval": "",
    "health_fast_interval": "",
    "health_down_interval": "",
    "health_rise": "",
    "health_fall": "",
    "backend_tls": "",
    "backend_tls_policy": "",
    "backend_tls_ca": "",
    "proxy_protocol": False,
    "backend_http_version": "",
    "listen_tls_policy": "",
    "max_connections": "",
    "server_timeout": "",
    "slow_start": "",
    "allow_from": (),
    "allow_ranges": "",
    "rate_limit": "",
    "rate_window": "",
    #
    # Dynamic blocking (B271): a trigger is what turns it on, and the time, the
    # window and the answer stand filled in so that typing one number is enough.
    #
    "block_requests": "",
    "block_errors": "",
    "block_connections": "",
    "block_window": DEFAULT_ABUSE_WINDOW,
    "block_for": "30m",
    "block_status": str(DEFAULT_BLOCK_STATUS),
    "block_exempt_from": (),
    "block_exempt_ranges": "",
    "deny_from": (),
    "deny_ranges": "",
    "deny_mode": "log",
    "deny_path_lists": (),
    "deny_paths": "",
    "deny_paths_mode": "log",
    "deny_paths_block_for": DEFAULT_RULE_BLOCK_FOR,
    "max_request_body": "",
    "max_path_length": "",
    "max_query_length": "",
    "rule_index": [],
    "rule_name": [],
    "rule_mode": [],
    "rule_block_for": [],
    "rule_path": [],
    "rule_query": [],
    "rule_match": [],
    "rule_header": [],
    "rule_header_match": [],
    "rule_header_value": [],
    "rule_source": [],
    "rule_methods": [],
    "rule_negate": [],
    #
    # Path limits (B517, 11; B520): a row of parallel lists each, in page order.
    #
    "limit_path": [],
    "limit_match": [],
    "limit_requests": [],
    "limit_window": [],
    "maintenance": False,
    "maintenance_message": "",
    "maintenance_through_from": (),
    "maintenance_through_ranges": "",
    "unavailable_message": "",
    "request_headers": "",
    "response_headers": "",
    #
    # Routes (B578): a card each, seven parallel lists in page order, what `/`
    # everything else becomes at the server (B583); and the pools after the
    # first, one mapping each.
    #
    "default_server": "",
    "default_to": "pool:0",
    "default_location": "",
    "default_status": "301",
    "default_keep": False,
    "route_path": [],
    "route_match": [],
    "route_to": [],
    "route_server": [],
    "route_location": [],
    "route_status": [],
    "route_keep": [],
    "pools": [],
    #
    # Carried, not shown (Fas 17, B223, B224): the object's advanced config is
    # edited in its own dialog, and the form only has to hand it back unchanged.
    # So does a pool the text writes - the form has no fields for it then.
    #
    "advanced": "",
    "handwritten_pool": False,
    #
    # The WAF engine (Fas 21, B234): mode, what happens when the engine does not
    # answer, and how strict. Exceptions are made on the WAF page and carried
    # here unchanged, as JSON, so a save from this form keeps them.
    #
    "waf_mode": "off",
    "waf_engine_error": WAF_ENGINE_ERROR_DEFAULT,
    "waf_paranoia": "1",
    "waf_observe": "",
    "waf_application": "",
    "waf_exceptions": "",
    "waf_large_bodies": "",
    #
    # Whose requests a protection that blocks only logs (26-12-27).
    #
    "waf_log_only_from": (),
    "waf_log_only_ranges": "",
    #
    # Virtual patching (B628), beside CRS and chosen by itself. Its exceptions
    # are carried as CRS's are.
    #
    "waf_patching": "off",
    "waf_patch_exceptions": "",
}


#
# What the check's Type box offers, and the whole of it. `Type` and a separate
# TLS box were two questions about one thing - the backend above says `No TLS`
# or `TLS` in one box, and the check has no business needing two.
#
# The document keeps the two fields it always had: HAProxy has a check *type*
# and a check *protocol*, and they are not the same axis. Joining them is the
# form's job, and these two functions are where it happens.
#
CHECK_TYPES = (
    ("disabled", "disabled"),
    ("http", "http"),
    ("https", "https"),
    ("tcp", "tcp"),
    ("tcp-tls", "tcp, TLS handshake"),
    ("ldap", "ldap"),
    ("ldap-tls", "ldap over TLS"),
    ("smtp", "smtp"),
    ("smtp-tls", "smtp over TLS"),
    ("dns", "dns query"),
    ("udp", "udp"),
)
#
# Which protocols each choice belongs to, so the form offers a dns object a dns
# check and HAProxy's objects the rest (Fas 19a B5). `disabled` is everybody's.
# A syslog pool is checked by keepalived (Fas 19b B4): a datagram, or a tcp
# connect to a port of the receiver's and nothing more - no TLS handshake.
#
CHECK_PROTOCOLS = {
    "disabled": "http https tcp dns syslog",
    "tcp": "http https tcp syslog",
    "dns": "dns",
    "udp": "syslog",
    **dict.fromkeys(("ldap", "ldap-tls", "smtp", "smtp-tls"), "tcp"),
}
#
# The choices the check speaks TLS under, each with the one it does not.
#
CHECKS_OVER_TLS = {"https": "http", "tcp-tls": "tcp", "ldap-tls": "ldap", "smtp-tls": "smtp"}
HAPROXY_PROTOCOLS = "http https tcp"
#
# The balancing choices, each with the protocols it is offered on: HAProxy's for
# HAProxy's objects, dnsdist's for a dns object and IPVS's for a syslog one.
#
BALANCE_CHOICES = tuple(
    (
        name,
        " ".join(
            protocol
            for protocol, offered in (
                (HAPROXY_PROTOCOLS, name in BALANCE),
                ("dns", name in DNS_BALANCE),
                ("syslog", name in SYSLOG_BALANCE),
            )
            if offered
        ),
    )
    for name in dict.fromkeys((*BALANCE, *DNS_BALANCE, *SYSLOG_BALANCE))
)
#
# The question a dns check asks: dnsdist's default first, written as nothing.
#
QUERY_TYPES = (("", "default (A)"), *((name, name) for name in DNS_QUERY_TYPES))
#
# An http check's method (B517 p. 3); empty is the model's GET, and is what the
# form writes for it, so an object that never chose one keeps its document.
#
HEALTH_METHOD_CHOICES = (
    ("", DEFAULT_HEALTH_METHOD),
    *((name, name) for name in HEALTH_METHODS if name != DEFAULT_HEALTH_METHOD),
)
#
# The port an empty field means, for the shapes that name their own: a resolver
# is asked on 53 and syslog over UDP is sent to 514 everywhere but a lab.
#
OWN_PORTS = {"dns": 53, "syslog": 514}


def check_kind(chosen: str) -> str:
    """The document's `health.type` for what the box says."""

    kind = CHECKS_OVER_TLS.get(chosen, chosen)
    return kind if kind in HEALTH_TYPES else "disabled"


def check_tls(chosen: str, backend_tls: str) -> bool | None:
    """The document's `health.tls`, written only where it differs from the backend.

    `None` means the document says nothing, which is HAProxy following the backend
    - and it is deliberately what a plain check on a plain backend and a TLS check
    on a TLS backend both produce. An object that already says nothing keeps
    saying nothing when it is loaded and saved, so the generated file does not
    gain a line for a change nobody made.
    """

    backend_is_tls = bool(backend_tls)
    if chosen in CHECKS_OVER_TLS:
        return None if backend_is_tls else True
    if chosen in CHECKS_OVER_TLS.values():
        return False if backend_is_tls else None
    return None


def check_type_of(health: Mapping[str, Any], backend_tls: str) -> str:
    """What the box says for a document that has already been written.

    The value shown is what the check will actually do, which is why the backend
    is read here too: a document that says nothing about a check's protocol on
    a backend reached over TLS describes a TLS check, and a box reading `http`
    would be the form telling somebody something untrue.
    """

    #
    # A pool that names no check has the model's own, which the box calls
    # `disabled` (`_with_an_unwritten_check_said`).
    #
    kind = str(health.get("type", "") or "disabled")
    over_tls = {plain: tls for tls, plain in CHECKS_OVER_TLS.items()}.get(kind)
    if over_tls is None:
        return kind
    written = health.get("tls")
    speaks = written if isinstance(written, bool) else bool(backend_tls)
    return over_tls if speaks else kind


def suggested_cookie(name: str) -> str:
    """The session cookie name offered for an object that has none yet.

    Prefixed so it is recognisable as this system's in a browser's cookie list,
    and next to the object's own name so two sites do not overwrite each
    other's. Cookie names are case-sensitive, so the suggestion picks one
    casing and stays with it.
    """

    return f"hap_{name}" if name else "hap_site"


#
# A refusal about one route card: `<object>.routes[i]`, `i` from 1 (B578).
#
ROUTE_INDEX = re.compile(r"^[^.]+\.routes\[(0|[1-9][0-9]*)\]")


@dataclass(frozen=True, slots=True)
class Preview:
    """What the page shows: the object, the configuration, or what is wrong.

    `problem` is a single readable sentence rather than a list, because every
    refusal the engine raises names one thing and says what it should be. Two
    of them at once would mean the first was not answered.
    """

    document: str = ""
    files: dict[str, str] = field(default_factory=dict)
    problem: str | None = None
    #
    # Whether the refusal is about this object or about how it sits beside its
    # neighbours. The model refuses documents that are not objects; the
    # generator refuses objects that clash with the ones already there. Only
    # the first kind means the person has not finished writing something, and
    # only the first kind should stop them from saving what they have.
    #
    about_the_object: bool = False
    #
    # Whether the object was generated beside the cluster's others, so that a
    # clash with a neighbour would have been found. False when the cluster's
    # network description is missing or stale: the object is then known only to be valid on
    # its own, and the page must not say more (26-10-03).
    #
    beside_others: bool = False
    #
    # What could not be checked because a reading is missing, where nothing is
    # wrong: the certificate or CA the object names cannot be looked up while
    # the cluster's certificates have not been read. Not a refusal, so not a
    # `problem`: a publish reads the cluster's own configuration and does not
    # depend on the cache (pass 21, Q04).
    #
    unchecked: str = ""
    #
    # The route cards of this object the refusal is about, as the engine said
    # it (review 26-12-12, K2): None where it said nothing, and the sentence is
    # read instead; empty where it is about another object's routes.
    #
    problem_routes: tuple[int, ...] | None = None

    @property
    def problem_field(self) -> str:
        """The field a refusal names, when it names one.

        Every refusal the engine raises begins with the path of the thing it is
        about - `app.listen.certificate`, `shop.backends.web.servers` - so the
        page can show that as the subject rather than leaving the reader to
        find it inside a sentence.
        """

        if self.problem is None:
            return ""
        head = self.problem.split(" ", 1)[0]
        return head if "." in head and head[0].isalnum() else ""

    @property
    def refused_routes(self) -> tuple[int, ...]:
        """The route cards a refusal is about: both of a path chosen twice, or the one it names (B578, K2).

        The form writes `/` first and the cards after it in the order they are
        drawn, so `routes[i]` is the card at position `i`, and `routes[0]` the
        card of `/` everything else (B583). What the engine said comes first;
        `<object>.routes[i]…` at the front of the sentence is read only where
        it said nothing.
        """

        if self.problem is None:
            return ()
        if self.problem_routes is not None:
            return self.problem_routes
        found = ROUTE_INDEX.search(self.problem_field)
        return (int(found.group(1)),) if found else ()

    @property
    def problem_text(self) -> str:
        """What is wrong with it, with the field taken off the front."""

        if self.problem is None:
            return ""
        if not self.problem_field:
            return self.problem
        return self.problem[len(self.problem_field) :].lstrip()


def _servers(raw: str) -> list[dict[str, object]]:
    """One `host:port` per line, `weight N` and `backup` after it where wanted.

    Parsed here rather than in the model because this is the only place the
    shorthand exists: the stored object spells host, port, weight and backup
    out, and a reader of that file should not have to know a form convention to
    understand it.

    `backup` and `weight` are the model's whole remaining server fields, so a
    backend written here can say everything a backend may say (B263 added the
    weight). The two words may come in either order; the range of a weight is
    the model's to judge, so a number out of range is refused with its words.
    """

    servers: list[dict[str, object]] = []
    for line in raw.splitlines():
        entry = line.strip()
        if not entry:
            continue
        address, *words = entry.split()
        server: dict[str, object] = {}
        #
        # Only the exact words count. Anything else is part of a line that is
        # not an address, and saying so names the real mistake - a line reading
        # "not a server" is not a server carrying an unknown flag.
        #
        position = 0
        while position < len(words):
            word = words[position].lower()
            if word == "backup" and "backup" not in server:
                server["backup"] = True
                position += 1
            elif word == "weight" and "weight" not in server:
                value = words[position + 1] if position + 1 < len(words) else ""
                if not is_digits(value):
                    raise ValueError(
                        f"{entry!r}: weight needs a number after it, such as weight 50"
                    )
                server["weight"] = int(value)
                position += 2
            else:
                raise ValueError(f"{entry!r} is not a host and port, such as 198.51.100.10:8080")
        host, separator, port = address.rpartition(":")
        if not separator or not is_digits(port):
            raise ValueError(f"{entry!r} is not a host and port, such as 198.51.100.10:8080")
        servers.append({"host": host, "port": int(port), **server})
    if not servers:
        raise ValueError("a backend needs at least one server")
    #
    # Every member a standby is a backend with nothing serving it. HAProxy would
    # accept it; the person writing it meant something else.
    #
    if all(server.get("backup") for server in servers):
        raise ValueError("every server is a backup, so nothing would take traffic")
    return servers


#
# Fields the form hides for a shape, by protocol (26-10-06). A hidden field still
# posts whatever it held, and sending that on had the engine refuse a dns object
# for hostnames left from before the protocol was changed - a refusal about a
# field the person could no longer see or clear. What the form hides, it does
# not send. The form's blocks hide the same ones (`form_groups.BLOCKS`).
#
BLOCK_FIELDS = (
    "block_requests",
    "block_errors",
    "block_connections",
    "block_window",
    "block_for",
    "block_status",
    "block_exempt_from",
    "block_exempt_ranges",
)
HIDDEN_FOR: Mapping[str, tuple[str, ...]] = {
    "tcp": (
        #
        # A raw port counts new connections, and its connection is closed
        # rather than answered (B271). A site's `block_connections` is never
        # read: `_blocking_document` asks only for the protocol's triggers.
        #
        "block_requests",
        "block_errors",
        "block_status",
        "hostnames",
        "certificate",
        "listen_tls_policy",
        "backend_http_version",
        "redirect_http",
        "hsts",
        "max_request_body",
        "max_path_length",
        "max_query_length",
        #
        # A raw connection carries no path to refuse on (B527).
        #
        "deny_path_lists",
        "deny_paths",
        "deny_paths_mode",
        "deny_paths_block_for",
        "cookie",
        "maintenance",
        "maintenance_message",
        "maintenance_through_from",
        "maintenance_through_ranges",
        "unavailable_message",
        "request_headers",
        "response_headers",
        #
        # Routes and further pools are an http or https object's (B578): a raw
        # port has one backend.
        #
        "route_path",
        "route_match",
        "route_to",
        "default_server",
        "default_to",
        "default_location",
        "default_status",
        "default_keep",
        "route_server",
        "route_location",
        "route_status",
        "route_keep",
        "pools",
        #
        # Every WAF field, not only the mode: a strictness left from an http
        # object wrote a `waf` block the model refuses on a raw port, and the
        # object could not be saved (26-12-10).
        #
        "waf_mode",
        "waf_engine_error",
        "waf_paranoia",
        "waf_observe",
        "waf_application",
        "waf_exceptions",
        "waf_large_bodies",
        "waf_log_only_from",
        "waf_log_only_ranges",
        "waf_patching",
        "waf_patch_exceptions",
    ),
}
HIDDEN_FOR = {
    **HIDDEN_FOR,
    "dns": (
        *HIDDEN_FOR["tcp"],
        *BLOCK_FIELDS,
        "rate_limit",
        "rate_window",
        "deny_from",
        "deny_ranges",
        "backend_tls",
        "backend_tls_policy",
        "backend_tls_ca",
        "proxy_protocol",
        "max_connections",
        "server_timeout",
        "slow_start",
        "balance_key",
        "health_port",
        "health_fast_interval",
        "health_down_interval",
    ),
}
HIDDEN_FOR = {
    **HIDDEN_FOR,
    #
    # IPVS forwards packets and keepalived checks the receivers (Fas 19b B4):
    # no list of who may send, no address to leave from, and a check that is a
    # datagram or a bare tcp connect, with no rise and no second pace.
    #
    "syslog": (
        #
        # Not the check's own port: keepalived's tcp check connects to one.
        #
        *(field for field in HIDDEN_FOR["dns"] if field != "health_port"),
        "allow_from",
        "allow_ranges",
        "source",
        "health_rise",
        "health_send",
        "health_expect",
    ),
}


def shown_only(form: Mapping[str, object]) -> dict[str, object]:
    """The form as the person sees it: what is hidden for its protocol emptied."""

    hidden = HIDDEN_FOR.get(str(form.get("protocol", "") or "").strip(), ())
    return {
        key: (() if isinstance(value, (list, tuple)) else "") if key in hidden else value
        for key, value in form.items()
    }


def saved_document(form: dict[str, object]) -> str:
    """The YAML the object is saved as: the form's, with each dns server name looked up (B261).

    The lookup is the manager's, through the resolve service, at the moment of
    saving - publishing looks nothing up. Kept apart from `build_document`,
    which stays a function of the form alone: the check that a stored object
    can be opened in the form rebuilds it, and must not ask DNS to do so. A
    name that gives no single address is refused as a server line the form
    cannot take is, as a `ValueError` saying why.
    """

    document = build_document(form)
    name = str(form.get("name", "") or "").strip() or "object"
    try:
        return dnsdist_config.with_addresses(name, document, resolve_socket.lookup)
    except ModelError:
        #
        # Not an object at all; `load_proxy` says why, as it does for any.
        #
        return document


def _blocking_document(form: Mapping[str, object], protocol: str) -> dict[str, object] | None:
    """`dynamic_block` as the form says it, or None while no trigger is written (B271).

    The window, the time and the answer stand filled in, so they mean nothing
    until a trigger does; the window and the answer are written only where they
    differ from the engine's defaults, so an object keeps saying what it said.
    Never blocked is the object's own (`never_blocked`), written by
    `build_document`; it needs no trigger here.
    """

    def text(key: str) -> str:
        return str(form.get(key, "") or "").strip()

    triggers = (
        (("block_connections", "max_new_connections", "New connections"),)
        if protocol == "tcp"
        else (
            ("block_requests", "max_requests", "Requests"),
            ("block_errors", "max_errors", "Errors"),
        )
    )
    written = [(key, name, label) for name, key, label in triggers if text(name)]
    if not written:
        return None
    block: dict[str, object] = {}
    window = text("block_window")
    if window and window != DEFAULT_ABUSE_WINDOW:
        block["window"] = window
    for key, name, label in written:
        if not is_digits(text(name)):
            raise ValueError(f"{label} must be a number")
        block[key] = int(text(name))
    if not text("block_for"):
        raise ValueError("Block for needs a time, such as 30m")
    block["block_for"] = text("block_for")
    if protocol != "tcp":
        status = text("block_status") or str(DEFAULT_BLOCK_STATUS)
        if not is_digits(status):
            raise ValueError("Answer with must be a status code")
        if int(status) != DEFAULT_BLOCK_STATUS:
            block["status"] = int(status)
    return block


def _pool_document(
    pool: Mapping[str, object],
    protocol: str,
    *,
    proxy_protocol: bool = False,
    handwritten: bool = False,
) -> dict[str, object]:
    """One pool as the document says it: the first pool's fields, or a further pool's (B578).

    One function for every pool, so a second pool cannot be written by other
    rules than the first. `pool` holds the pool's fields under their plain
    names, whichever names they were posted under.
    """

    def text(key: str) -> str:
        return str(pool.get(key, "") or "").strip()

    #
    # One box on the form, two fields in the document. `check_kind` and
    # `check_tls` are the whole of the translation; everything below reads the
    # document's own type so a `https` check is an http check with a protocol,
    # which is what HAProxy calls it too.
    #
    kind = check_kind(text("health_type"))
    health: dict[str, object] = {"type": kind}
    #
    # The check's own port is for the checks HAProxy makes and for a syslog
    # pool's tcp. The field sits in a group drawn for those alone, and a udp
    # check left with one typed before the type was changed would otherwise be
    # refused for a field nobody sees.
    #
    if kind in CHECKS_OVER_TLS.values() and text("health_port"):
        port = text("health_port")
        if not is_digits(port):
            raise ValueError("the health check port must be a number")
        health["port"] = int(port)
    if kind != "disabled":
        #
        # Left out when nobody wrote them, so the engine's own values stay the
        # engine's. A form that wrote 2s/2/3 into every object would freeze
        # today's defaults into every file it ever saved.
        #
        for field, key in (
            ("health_interval", "interval"),
            ("health_fast_interval", "fast_interval"),
            ("health_down_interval", "down_interval"),
            ("health_rise", "rise"),
            ("health_fall", "fall"),
        ):
            asked = text(field)
            if not asked:
                continue
            if key.endswith("interval"):
                health[key] = asked
                continue
            if not is_digits(asked):
                raise ValueError(f"the health check {key} must be a number of checks")
            health[key] = int(asked)
    if kind != "disabled":
        speaks = check_tls(text("health_type"), text("backend_tls"))
        if speaks is not None:
            health["tls"] = speaks
    if kind == "http":
        health["path"] = text("health_path") or "/"
        if text("health_host"):
            health["host"] = text("health_host")
        if text("health_expect_status"):
            status = text("health_expect_status")
            #
            # A status or a range, held to the model's own rule rather than to
            # a second one written here. The form used to accept a single
            # number only, while the document format and `http-check expect
            # status` both take a range - so `200-299` could be written into an
            # object, read back into this form, and refused on the way out. The
            # probe read it as a range the form could not produce, which is how
            # the difference was found.
            #
            if not STATUS_RANGE.fullmatch(status):
                raise ValueError(
                    "the expected status must be a status or a range, such as 200 or 200-299"
                )
            #
            # Written as text, because the model reads it as text: a status is
            # matched against a pattern that also has to accept `200-299`, and
            # a YAML integer is not a string. Until this it was written as a
            # number, so any value typed here produced a document the engine
            # refused - the field could not be used at all, and the refusal
            # named a rule the form gave no way to satisfy.
            #
            health["expect_status"] = status
        if text("health_expect_body"):
            health["expect_body"] = text("health_expect_body")
        if text("health_method") and text("health_method") != DEFAULT_HEALTH_METHOD:
            health["method"] = text("health_method")
    if kind == "tcp":
        #
        # A tcp check that sends nothing is a connect check, which is what the
        # type means on its own. These two turn it into a conversation.
        #
        if text("health_send"):
            health["send"] = text("health_send")
        if text("health_expect"):
            health["expect"] = text("health_expect")
    if kind == "smtp" and text("health_helo"):
        health["helo"] = text("health_helo")
    if kind == "dns":
        if text("health_query_name"):
            health["query_name"] = text("health_query_name")
        if text("health_query_type"):
            health["query_type"] = text("health_query_type")
        if pool.get("health_must_resolve"):
            health["must_resolve"] = True
        if not pool.get("health_over_tcp", True):
            health["over_tcp"] = False

    backend: dict[str, object] = {
        "balance": text("balance"),
        "health": health,
        "servers": [] if handwritten else _servers(text("servers")),
    }
    if text("balance_key"):
        backend["balance_key"] = text("balance_key")
    if text("cookie"):
        backend["cookie"] = text("cookie")
    if text("backend_tls"):
        backend_tls_box: dict[str, str] = {"verify": text("backend_tls")}
        if text("backend_tls") == "ca":
            backend_tls_box["ca"] = text("backend_tls_ca")
        #
        # Written only when it is not the default, so turning the field on and
        # off again leaves the document it started from. A published object that
        # never named a policy would otherwise gain a line the moment somebody
        # opened its page.
        #
        policy = text("backend_tls_policy")
        if policy and policy != DEFAULT_BACKEND_POLICY:
            backend_tls_box["policy"] = policy
        backend["tls"] = backend_tls_box
    if proxy_protocol:
        backend["proxy_protocol"] = "v2"
    #
    # HTTP/2 to the servers (B517 p. 14), an http or https object's alone;
    # HTTP/1.1 is the model's default and is not written.
    #
    if protocol in ("http", "https") and text("backend_http_version") == "2":
        backend["http_version"] = "2"
    if text("max_connections"):
        limit = text("max_connections")
        if not is_digits(limit):
            raise ValueError("the connection limit must be a number")
        backend["max_connections"] = int(limit)
    if text("server_timeout"):
        backend["server_timeout"] = text("server_timeout")
    if text("slow_start"):
        backend["slow_start"] = text("slow_start")
    return backend


def build_document(form: dict[str, object]) -> str:
    """The YAML the object would be stored as.

    Built as data and dumped, never assembled as text: a hostname or a cookie
    name typed into a form is not trusted to be YAML-safe, and quoting it by
    hand is how an input ends up meaning something structural.
    """

    form = shown_only(form)

    def text(key: str) -> str:
        return str(form.get(key, "") or "").strip()

    def flag(key: str) -> bool:
        return bool(form.get(key))

    protocol = text("protocol")
    listen: dict[str, object] = {"protocol": protocol}
    if protocol == "tcp":
        port = text("tcp_port")
        if not is_digits(port):
            raise ValueError("a tcp proxy must name the port it is served on")
        listen["port"] = int(port)
    if protocol in OWN_PORTS:
        #
        # The protocol's own port unless another is written: the model
        # requires the number, and the usual one is what an empty field means.
        #
        port = text("tcp_port") or str(OWN_PORTS[protocol])
        if not is_digits(port):
            raise ValueError("the port must be a number")
        listen["port"] = int(port)
    if text("vip"):
        listen["vip"] = text("vip")
    if text("source"):
        listen["source"] = text("source")
    if protocol == "https":
        if text("certificate"):
            listen["certificate"] = text("certificate")
        #
        # Only when the site asked for terms of its own. An empty field means
        # the VIP decides, and a key written for every object would move every
        # site off its VIP's policy the moment somebody opened its page.
        #
        if text("listen_tls_policy"):
            listen["tls"] = text("listen_tls_policy")
        if flag("redirect_http"):
            listen["redirect_http"] = True
        if flag("hsts"):
            max_age = text("hsts_max_age")
            if not is_digits(max_age):
                raise ValueError("the HSTS lifetime must be a number of seconds")
            listen["hsts"] = {
                "max_age": int(max_age),
                "include_subdomains": flag("hsts_subdomains"),
            }

    handwritten = flag("handwritten_pool")

    def first_pool() -> dict[str, object]:
        """The first pool's document, asked for only when something goes to it (B584)."""

        backend = _pool_document(
            form,
            protocol,
            #
            # A tcp pool's (B279); the box is not drawn for anything else, but a
            # protocol changed after ticking it would still post it.
            #
            proxy_protocol=protocol == "tcp" and flag("proxy_protocol"),
            handwritten=handwritten,
        )
        #
        # A pool the advanced config writes is `servers: []` and nothing else
        # (B224). The form shows no pool fields for it, so whatever they still
        # hold is not something anybody chose for this object.
        #
        return {"servers": []} if handwritten else backend

    hostnames = [name.strip() for name in text("hostnames").replace(",", "\n").splitlines()]
    #
    # The backend's name is carried rather than fixed. Objects written by hand
    # name their backend after what it serves, and a form that could only produce
    # `web` would rename somebody's `console` the first time they opened it -
    # which reads in a diff as a backend removed and another added.
    #
    # Left empty it is the object's name (2026-10-06): a pool's name is its
    # backend's in HAProxy and must be unique in the cluster (B250), and the
    # object's name already is. `web` was the default and met itself on the
    # second object of a cluster.
    #
    backend_name = text("backend") or text("name")
    document: dict[str, object] = {"schema": 1, "name": text("name")}
    #
    # Beside the name, as what the object is; absent rather than empty, so an
    # object nobody described reads as it did before the field existed.
    #
    if text("description"):
        document["description"] = text("description")
    written = [_ascii(name) for name in hostnames if name]
    routes: list[dict[str, object]] = []
    if protocol in OWN_PORT:
        #
        # A tcp object is an address, a port and one backend, and so is a dns
        # or syslog one. Hostnames and redirects are http's: the form hides them for
        # these shapes and `shown_only` has already emptied whatever they held
        # (26-10-06), so nothing of them reaches the document.
        #
        document["listen"] = listen
        document["backend"] = backend_name
    else:
        document["hostnames"] = written
        document["listen"] = listen
        routes = _routes(form, {**pool_names(form), "0": backend_name})
        document["routes"] = routes
    #
    # The first pool is written when something goes to it: an http or https
    # object whose everything else redirects may have no pool at all (B584),
    # and its fields stay on the page, greyed, for when one does again.
    #
    reached = {route.get("backend") for route in routes}
    backends: dict[str, object] = (
        {backend_name: first_pool()} if protocol in OWN_PORT or backend_name in reached else {}
    )
    #
    # Further pools (B578), an http or https object's: `shown_only` has emptied
    # them for the shapes with one backend.
    #
    for further_name, further in _further_pools(form, protocol):
        if further_name in backends:
            raise ValueError(
                f"{text('name')}.backends: two backends are named {further_name}; "
                "a backend's name must be unique"
            )
        backends[further_name] = further
    if backends:
        document["backends"] = backends
    selected = form.get("allow_from", ())
    allowed = (
        [str(name) for name in selected if str(name).strip()]
        if isinstance(selected, (list, tuple))
        else []
    )
    allowed += [
        entry.strip()
        for entry in text("allow_ranges").replace(",", "\n").splitlines()
        if entry.strip()
    ]
    if allowed:
        document["allow_from"] = allowed

    #
    # The one number means requests for a site and new connections for a raw
    # port; the key is chosen here so the form needs no second field that would
    # always be the wrong one for half the objects. The window is written only
    # when somebody wrote it, so an empty box keeps meaning the engine's default.
    #
    denied = _listed(form.get("deny_from", ())) + _entries(text("deny_ranges"))
    if denied:
        document["deny_from"] = {"mode": text("deny_mode") or "log", "sources": denied}
    #
    # A raw port has no requests to refuse on; the fields are hidden for it,
    # and a hidden field still posts, so the shape is decided here as it is for
    # hostnames.
    #
    if protocol not in OWN_PORT:
        #
        # The whole object's denied paths (B527): the lists chosen and its
        # own, one to a line. `block_for` only where the mode blocks, as a
        # rule writes it.
        #
        path_lists = _listed(form.get("deny_path_lists", ()))
        own_paths = [line.strip() for line in text("deny_paths").splitlines() if line.strip()]
        if path_lists or own_paths:
            mode = text("deny_paths_mode") or "log"
            denied_paths: dict[str, Any] = {"mode": mode}
            if path_lists:
                denied_paths["lists"] = path_lists
            if own_paths:
                denied_paths["paths"] = own_paths
            if mode == "block":
                denied_paths["block_for"] = text("deny_paths_block_for") or DEFAULT_RULE_BLOCK_FOR
            document["deny_paths"] = denied_paths
        rules = [_rule_document(rule) for rule in access_rules(form)]
        if rules:
            document["deny_rules"] = rules
        limits = [_limit_document(limit) for limit in path_limits(form)]
        if limits:
            document["path_limits"] = limits
        if text("max_request_body"):
            document["max_request_body"] = text("max_request_body")
        for key, label in (
            ("max_path_length", "Max path length"),
            ("max_query_length", "Max query length"),
        ):
            if value := text(key):
                if not is_digits(value):
                    raise ValueError(f"{label} must be a number")
                document[key] = int(value)

    if text("rate_limit"):
        limit = text("rate_limit")
        if not is_digits(limit):
            raise ValueError("the rate limit must be a number")
        rate: dict[str, object] = {}
        if text("rate_window"):
            rate["window"] = text("rate_window")
        rate["max_new_connections" if protocol == "tcp" else "max_requests"] = int(limit)
        document["rate_limit"] = rate
    elif text("rate_window"):
        raise ValueError("a rate limit window needs a limit")

    blocking = _blocking_document(form, protocol)
    if blocking is not None:
        document["dynamic_block"] = blocking
    if protocol in ("http", "https", "tcp"):
        never = _listed(form.get("block_exempt_from", ())) + _entries(text("block_exempt_ranges"))
        if never:
            document["never_blocked"] = never

    #
    # Written last because it is the one field that is about the object's state
    # rather than its shape, and reading it at the end of the document says so.
    # The message is not defaulted here: the engine requires one, and a default
    # written by the form would be this module quietly deciding what a visitor
    # is told.
    #
    if flag("maintenance"):
        maintenance: dict[str, object] = {"message": text("maintenance_message")}
        through = _listed(form.get("maintenance_through_from", ())) + _entries(
            text("maintenance_through_ranges")
        )
        if through:
            maintenance["let_through"] = through
        document["maintenance"] = maintenance
    if text("unavailable_message"):
        document["unavailable"] = {"message": text("unavailable_message")}

    headers = {
        phase: _header_edits(text(f"{phase}_headers"), phase) for phase in ("request", "response")
    }
    if any(headers.values()):
        document["headers"] = {phase: edits for phase, edits in headers.items() if edits}

    #
    # Not stripped like the fields above: the first line's indentation is part of
    # the text. Normalised as the engine stores it, so carrying it through the
    # browser - which sends its line ends as CRLF - changes nothing.
    #
    waf = waf_block(
        text("waf_mode") or "off",
        text("waf_engine_error") or WAF_ENGINE_ERROR_DEFAULT,
        text("waf_paranoia") or "1",
        str(form.get("waf_exceptions", "") or ""),
        str(form.get("waf_large_bodies", "") or ""),
        text("waf_observe"),
        text("waf_application"),
        patching=text("waf_patching") or "off",
        patch_exceptions=str(form.get("waf_patch_exceptions", "") or ""),
        log_only_from=[
            *_listed(form.get("waf_log_only_from", ())),
            *_entries(text("waf_log_only_ranges")),
        ],
    )
    if waf is not None:
        document["waf"] = waf

    advanced = normalise_advanced(str(form.get("advanced", "") or ""))
    if advanced:
        document["advanced"] = advanced

    return dump_document(document)


WAF_EXCEPTION_KEYS = ("rule", "field", "paths", "reason", "by", "at", "counter")
PATCH_EXCEPTION_KEYS = ("patch", "paths", "reason", "by", "at")


def canonical_patch_exception(value: Any) -> Any:
    """One virtual patch let through, as `canonical_waf_exception` writes a CRS rule (B628)."""

    return canonical_waf_exception(value, PATCH_EXCEPTION_KEYS)


def canonical_waf_exception(value: Any, keys: tuple[str, ...] = WAF_EXCEPTION_KEYS) -> Any:
    """One exception in the form the form writes: its keys in order, empty ones left out.

    Anything that is not the shape of one is handed on as it is, for the engine
    to refuse in its own words.
    """

    if not isinstance(value, Mapping):
        return value
    out: dict[str, Any] = {keys[0]: value.get(keys[0])}
    for key in keys[1:]:
        item = value.get(key)
        #
        # As the engine reads it: YAML's unquoted time is the same value as the
        # quoted form only in UTC and to the second; any other is left for the
        # engine to refuse.
        #
        if isinstance(item, datetime) and item.utcoffset() == timedelta(0) and not item.microsecond:
            item = item.strftime("%Y-%m-%dT%H:%M:%SZ")
        if key == "paths" and isinstance(item, list) and all(isinstance(p, str) for p in item):
            item = sorted(item)
        if item not in (None, "", []):
            out[key] = item
    out.update({key: item for key, item in value.items() if key not in keys})
    return out


def _with_counters(listed: list[Any]) -> list[Any]:
    """The exceptions, each with the number of its counter where that is not plain (26-12-25).

    An exception keeps its counter when another on the same rule is removed, so
    the numbers are written down before anything is: every reader and writer of
    the list comes through `canonical_waf`. One alone on its rule has the first
    without saying so.
    """

    placed = [
        place
        for place, item in enumerate(listed)
        if isinstance(item, Mapping)
        and isinstance(item.get("rule"), int)
        and (item.get("counter") is None or isinstance(item["counter"], int))
    ]
    rules = Counter(listed[place]["rule"] for place in placed)
    numbers = waf_counter_numbers(
        (listed[place]["rule"], listed[place].get("counter")) for place in placed
    )
    out = list(listed)
    for place, number in zip(placed, numbers, strict=True):
        rest = {key: item for key, item in listed[place].items() if key != "counter"}
        said = number is not None and (number != 1 or rules[rest["rule"]] > 1)
        out[place] = canonical_waf_exception({**rest, "counter": number} if said else rest)
    return out


def canonical_waf(value: Any) -> Any:
    """`waf` with every setting written out, as the form writes it, or None for none.

    A block that says no more than `mode: off` with the defaults is the same
    object as one without `waf`, and the form writes it as none.
    """

    if not isinstance(value, Mapping):
        return value
    mode = value.get("mode", "log")
    out: dict[str, Any] = {
        "mode": "off" if mode is False else mode,
        "on_engine_error": value.get("on_engine_error", WAF_ENGINE_ERROR_DEFAULT),
        "paranoia": value.get("paranoia", 1),
    }
    if value.get("observe") is not None:
        out["observe"] = value["observe"]
    listed = value.get("exceptions", [])
    if isinstance(listed, list):
        if listed:
            out["exceptions"] = _with_counters([canonical_waf_exception(item) for item in listed])
    else:
        out["exceptions"] = listed
    large = value.get("large_bodies", [])
    if large != []:
        out["large_bodies"] = large
    spared = value.get("log_only_from", [])
    if spared != []:
        out["log_only_from"] = spared
    #
    # Off is what an object without the key has, and YAML's unquoted `off` is
    # false (B628).
    #
    patching = value.get("virtual_patching", "off")
    if patching not in ("off", False):
        out["virtual_patching"] = patching
    patches = value.get("patch_exceptions", [])
    if isinstance(patches, list):
        if patches:
            out["patch_exceptions"] = [canonical_patch_exception(item) for item in patches]
    else:
        out["patch_exceptions"] = patches
    written = (
        *out,
        "exceptions",
        "large_bodies",
        "log_only_from",
        "mode",
        "virtual_patching",
        "patch_exceptions",
    )
    out.update({key: item for key, item in value.items() if key not in written})
    if out == {"mode": "off", "on_engine_error": WAF_ENGINE_ERROR_DEFAULT, "paranoia": 1}:
        return None
    return out


def _carried_exceptions(carried: str) -> list[Any]:
    try:
        listed = json.loads(carried) if carried.strip() else []
    except ValueError:
        raise ValueError("the WAF exceptions could not be read") from None
    if not isinstance(listed, list):
        raise ValueError("the WAF exceptions could not be read")
    return listed


def waf_block(
    mode: str,
    engine_error: str,
    paranoia: str,
    exceptions: str,
    large_bodies: str = "",
    observe: str = "",
    application: str = "",
    *,
    patching: str = "off",
    patch_exceptions: str = "",
    log_only_from: Sequence[str] = (),
) -> dict[str, Any] | None:
    """The `waf` block the form's fields describe; `large_bodies` one path per line.

    `observe` empty is none (B557); the model says whether the level is above
    the strictness, so the form and a document refuse it in the same words.
    `application` empty is none (B569); the model names the ones there are.
    """

    listed = _carried_exceptions(exceptions)
    patches = _carried_exceptions(patch_exceptions)
    if not is_digits(paranoia):
        raise ValueError("the WAF strictness level must be 1, 2, 3 or 4")
    if observe and not is_digits(observe):
        raise ValueError("the WAF observe level must be 2, 3 or 4")
    block = canonical_waf(
        {
            "mode": mode,
            "on_engine_error": engine_error,
            "paranoia": int(paranoia),
            **({"observe": int(observe)} if observe else {}),
            **({"application": application} if application else {}),
            "exceptions": listed,
            "large_bodies": [line.strip() for line in large_bodies.splitlines() if line.strip()],
            "log_only_from": list(log_only_from),
            "virtual_patching": patching,
            "patch_exceptions": patches,
        }
    )
    return block if isinstance(block, dict) else None


def waf_fields(data: Mapping[str, Any], networks: Collection[str] = ()) -> dict[str, Any]:
    """The form's WAF fields for a stored object."""

    block = canonical_waf(data.get("waf"))
    if not isinstance(block, Mapping):
        return {
            "waf_mode": "off",
            "waf_engine_error": WAF_ENGINE_ERROR_DEFAULT,
            "waf_paranoia": "1",
            "waf_observe": "",
            "waf_application": "",
            "waf_exceptions": "",
            "waf_large_bodies": "",
            "waf_log_only_from": (),
            "waf_log_only_ranges": "",
            "waf_patching": "off",
            "waf_patch_exceptions": "",
        }
    listed = block.get("exceptions", [])
    patches = block.get("patch_exceptions", [])
    large = block.get("large_bodies", [])
    listed_only = block.get("log_only_from", [])
    spared = [str(entry) for entry in listed_only] if isinstance(listed_only, list) else []
    known = set(networks)
    return {
        "waf_mode": str(block.get("mode", "log")),
        "waf_engine_error": str(block.get("on_engine_error", WAF_ENGINE_ERROR_DEFAULT)),
        "waf_paranoia": str(block.get("paranoia", 1)),
        "waf_observe": "" if block.get("observe") is None else str(block.get("observe")),
        "waf_application": str(block.get("application") or ""),
        "waf_exceptions": json.dumps(listed, separators=(",", ":")) if listed else "",
        "waf_large_bodies": "\n".join(str(path) for path in large)
        if isinstance(large, list)
        else "",
        "waf_log_only_from": tuple(entry for entry in spared if entry in known),
        "waf_log_only_ranges": "\n".join(entry for entry in spared if entry not in known),
        "waf_patching": str(block.get("virtual_patching", "off")),
        "waf_patch_exceptions": json.dumps(patches, separators=(",", ":")) if patches else "",
    }


ROUTE_FIELDS = ("path", "match", "to", "server", "location", "status", "keep")
#
# Where a route sends what it matches: `pool:<key>` (the first pool is `0`) or
# a redirect. The key, not the name, so renaming a pool moves no route.
#
FIRST_POOL = "pool:0"
REDIRECT = "redirect"
#
# The form's own bound on what it shows (B578): a guard against an absurd post,
# kept in step with `editor.MAX_ROUTES` and `editor.MAX_EXTRA_POOLS`. An
# object past them is one the form cannot open.
#
FORM_MAX_ROUTES = 64
FORM_MAX_EXTRA_POOLS = 31


def pool_names(form: Mapping[str, Any]) -> dict[str, str]:
    """Each pool's key and the name it is written under, first pool first.

    An empty name is the object's own for the first pool, as it always was, and
    `<object>-<n+1>` for a further one - the placeholder its field shows.
    """

    proxy = str(form.get("name", "") or "").strip()
    names = {"0": str(form.get("backend", "") or "").strip() or proxy}
    pools = form.get("pools", ())
    for pool in pools if isinstance(pools, (list, tuple)) else ():
        if not isinstance(pool, Mapping):
            continue
        key = str(pool.get("key", "") or "")
        number = int(key) + 1 if is_digits(key, limit=3) else 2
        names[key] = str(pool.get("backend", "") or "").strip() or f"{proxy}-{number}"
    return names


def _route_path_key(path: str) -> str:
    return path.strip().rstrip("/") or "/"


def route_cards(form: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The form's routes as one mapping each, in the order they are written (B578).

    Read from the parallel lists the page posts, as `path_limits` reads its
    limits; a list shorter than the others reads as empty for that row, and the
    refusal says what is missing. Sorted by path and match - the order the
    document is written in and the cards are drawn in - so a refusal about
    `routes[i]` is about card `i - 1`. `/` everything else is not a card.
    """

    def column(name: str) -> list[str]:
        value = form.get(f"route_{name}", ())
        return [str(item) for item in value] if isinstance(value, (list, tuple)) else []

    columns = {name: column(name) for name in ROUTE_FIELDS}
    rows = max((len(values) for values in columns.values()), default=0)
    names = pool_names(form)
    cards: list[dict[str, Any]] = []
    for position in range(rows):
        card: dict[str, Any] = {
            name: (values[position].strip() if position < len(values) else "")
            for name, values in columns.items()
        }
        card["match"] = card["match"] or "prefix"
        card["to"] = card["to"] or FIRST_POOL
        card["status"] = card["status"] or "301"
        cards.append(card)
    cards.sort(key=lambda card: (_route_path_key(card["path"]), card["match"]))
    for index, card in enumerate(cards, start=1):
        card["position"] = index
        card["summary"] = route_summary(card, names)
    return cards


def route_summary(card: Mapping[str, Any], names: Mapping[str, str]) -> str:
    """The line a folded route shows beside its path."""

    if card["to"] == REDIRECT:
        return (
            f"{card['match']} · {redirect_summary(card['status'], card['location'], card['keep'])}"
        )
    target = names.get(str(card["to"]).removeprefix("pool:"), "?")
    rewritten = f" · as {card['server']}" if card["server"] else ""
    return f"{card['match']} → {target}{rewritten}"


def redirect_summary(status: str, location: str, keep: object) -> str:
    """`301 to https://...`, with `/…` where the rest of the path follows (B586)."""

    target = location or "?"
    if keep and location:
        target = location.rstrip("/") + "/…"
    return f"{status or '301'} to {target}"


def route_rewrite(path: str, server: str) -> dict[str, str]:
    """A route's `strip_prefix` and `add_prefix` from its *Path at server* (B583).

    What matched the path is replaced by the value: `/api` as `/v2` strips
    `/api` and adds `/v2`, as `/` strips it alone. On `/` nothing can be
    stripped, so the value is put in front. Empty, or `/` on `/`, is no
    rewrite.
    """

    key = _route_path_key(path)
    if not server or (key == "/" and server.rstrip("/") == ""):
        return {}
    if key == "/":
        return {"add_prefix": server}
    if server.rstrip("/") == "":
        return {"strip_prefix": key}
    return {"strip_prefix": key, "add_prefix": server}


def route_server(route: Mapping[str, Any]) -> str | None:
    """A stored route's *Path at server*, or None when the one field cannot say it.

    The inverse of `route_rewrite`: a strip of the route's whole path, with or
    without a prefix added, and on `/` a prefix added. A strip of only part of
    the path, or a prefix added in front of a deeper path, reaches the server
    the same way as some whole-path rewrite but is written differently, and
    the form writes back what it read (B70).
    """

    strip, add = route.get("strip_prefix"), route.get("add_prefix")
    if strip is None and add is None:
        return ""
    key = _route_path_key(str(route.get("path", "") or ""))
    if key == "/":
        return str(add) if strip is None and isinstance(add, str) else None
    if strip is not None and _route_path_key(str(strip)) == key:
        return str(add) if isinstance(add, str) else "/"
    return None


def _routes(form: Mapping[str, Any], names: Mapping[str, str]) -> list[dict[str, object]]:
    """The object's routes: `/` everything else, then each card (B578).

    `/` stays a prefix: it is the catch-all the object is built around, and a
    route sorts ahead of it by `order_routes` when it is deeper or exact. It
    goes to the first pool, rewritten or not (B583), or answers with a
    redirect, which redirects the whole site (B584).

    A refusal here names `<object>.routes[i]`, as the model's do, and says
    which card it is about as they do (`ConfigError.routes`, K2), so the page
    shows it on the card whatever the sentence says. A card's greyed fields are not written: a redirect's
    path rewrite and a pool route's address stay on the page, untouched, in
    case the choice is changed back. Each route rewrites its own way, whatever
    pool it shares (B585).
    """

    proxy = str(form.get("name", "") or "").strip()
    try:
        routes: list[dict[str, object]] = [_root_route(form, names, proxy)]
    except ValueError as exc:
        raise ConfigError(str(exc), subject=proxy, routes=(0,)) from None
    for card in route_cards(form):
        try:
            routes.append(_card_route(card, names, proxy))
        except ValueError as exc:
            raise ConfigError(str(exc), subject=proxy, routes=(int(card["position"]),)) from None
    return routes


def _root_route(form: Mapping[str, Any], names: Mapping[str, str], proxy: str) -> dict[str, object]:
    """`/` everything else: the first pool, rewritten or not, or a redirect of the whole site."""

    root: dict[str, object] = {"path": "/"}
    if str(form.get("default_to", "") or "") == REDIRECT:
        root["redirect"] = _redirect(
            f"{proxy}.routes[0]",
            str(form.get("default_location", "") or "").strip(),
            str(form.get("default_status", "") or "").strip() or "301",
            bool(form.get("default_keep")),
        )
    else:
        default_server = str(form.get("default_server", "") or "").strip()
        _check_server(f"{proxy}.routes[0]", default_server)
        root["backend"] = names["0"]
        root.update(route_rewrite("/", default_server))
    return root


def _card_route(card: Mapping[str, Any], names: Mapping[str, str], proxy: str) -> dict[str, object]:
    """One card's route; a refusal names `<object>.routes[<its position>]`."""

    where = f"{proxy}.routes[{card['position']}]"
    path, match = card["path"], card["match"]
    if not path:
        raise ValueError(f"{where}.path is required")
    #
    # Named here, in the form's own words, rather than left to the engine.
    # The engine's answer - "routes matches the same path twice" - is true
    # and describes a document the person never saw. `/` everything else is
    # the backend's, so a route of its own on `/` has to be exact: the site
    # root answering with a redirect to the page the application starts at
    # is common enough that meeting it with a puzzle is the wrong answer.
    #
    if _route_path_key(path) == "/" and match != "exact":
        raise ValueError(
            f"{where}.match must be exact: / and everything else already has its card, "
            "so this route can answer only that one address"
        )
    route: dict[str, object] = {"path": path}
    if match == "exact":
        route["match"] = match
    if card["to"] == REDIRECT:
        route["redirect"] = _redirect(
            where, card["location"], card["status"], card["keep"] == "yes"
        )
    else:
        key = str(card["to"]).removeprefix("pool:")
        if not str(card["to"]).startswith("pool:") or key not in names:
            raise ValueError(f"{where}.backend names a backend that is no longer on the form")
        route["backend"] = names[key]
        _check_server(where, card["server"])
        route.update(route_rewrite(path, card["server"]))
    return route


def _redirect(where: str, location: str, status: str, keep: bool = False) -> dict[str, object]:
    if not location:
        raise ValueError(f"{where}.redirect.location is required")
    if not is_digits(status):
        raise ValueError(f"{where}.redirect.status must be a number")
    redirect: dict[str, object] = {"location": location, "status": int(status)}
    if keep:
        redirect["keep_path"] = True
    return redirect


def _check_server(where: str, server: str) -> None:
    if server and not server.startswith("/"):
        raise ValueError(f"{where} Path at server is a path and starts with /: {server}")
    if len(server) > 1 and not server.strip("/"):
        raise ValueError(f"{where} Path at server is / or a path below it, not {server}")


def _further_pools(form: Mapping[str, Any], protocol: str) -> list[tuple[str, dict[str, object]]]:
    """Each further pool's name and document, in page order (B578)."""

    names = pool_names(form)
    pools = form.get("pools", ())
    return [
        (names[str(pool.get("key", "") or "")], _pool_document(pool, protocol))
        for pool in (pools if isinstance(pools, (list, tuple)) else ())
        if isinstance(pool, Mapping)
    ]


def _route_fields(data: Mapping[str, Any]) -> dict[str, Any]:
    """The object's routes and further pools as the form's fields (B578).

    `first` is the pool the `/` prefix route sends to, or "" where there is
    none (a tcp object, or one the form cannot express - the round trip then
    says what). Where `/` redirects (B584), the first pool is the document's
    first, which a card goes to, or none at all. Every other pool is a further
    pool, in the document's order; every other route a card.
    """

    columns: dict[str, Any] = {f"route_{name}": [] for name in ROUTE_FIELDS}
    raw_routes = data.get("routes")
    routes = (
        [route for route in raw_routes if isinstance(route, Mapping)]
        if isinstance(raw_routes, list)
        else []
    )
    first = ""
    default: dict[str, Any] = {"default_server": "", "default_to": FIRST_POOL}
    rest: list[Mapping[str, Any]] = []
    for route in routes:
        root = (
            default["default_to"] == FIRST_POOL
            and not first
            and _route_path_key(str(route.get("path", "") or "")) == "/"
            and route.get("match", "prefix") == "prefix"
        )
        redirect = _sub(route, "redirect")
        if root and isinstance(route.get("backend"), str) and route_server(route) is not None:
            first = str(route["backend"])
            default["default_server"] = route_server(route) or ""
        elif root and redirect:
            default = {
                "default_server": "",
                "default_to": REDIRECT,
                "default_location": str(redirect.get("location", "") or ""),
                "default_status": str(redirect.get("status", "") or "301"),
                "default_keep": redirect.get("keep_path") is True,
            }
        else:
            rest.append(route)
    redirecting = default["default_to"] == REDIRECT
    if routes and not first and not redirecting:
        raise ValueError(
            "routes: the form sends everything else to its first backend or a redirect with a "
            "/ prefix route, and this proxy has none"
        )
    backends = _sub(data, "backends")
    if redirecting:
        first = next((str(name) for name in backends), "")
    further = [str(name) for name in backends if str(name) != first] if routes else []
    if len(rest) > FORM_MAX_ROUTES or len(further) > FORM_MAX_EXTRA_POOLS:
        raise ValueError(
            f"routes: the form shows at most {FORM_MAX_ROUTES} routes and "
            f"{FORM_MAX_EXTRA_POOLS + 1} backends"
        )
    keys = {name: str(index) for index, name in enumerate(further, start=1)}
    #
    # In the order the form writes them and draws its cards in, so a refusal
    # about `routes[i]` is about card `i - 1` from the first time the page opens.
    #
    rest.sort(
        key=lambda route: (
            _route_path_key(str(route.get("path", "") or "")),
            str(route.get("match", "prefix") or "prefix"),
        )
    )
    for route in rest:
        redirect = _sub(route, "redirect")
        backend = route.get("backend")
        columns["route_path"].append(str(route.get("path", "") or ""))
        columns["route_match"].append(str(route.get("match", "prefix") or "prefix"))
        columns["route_to"].append(
            REDIRECT
            if redirect
            else FIRST_POOL
            if backend == first
            else f"pool:{keys.get(str(backend), '')}"
        )
        server = route_server(route)
        if server is None:
            raise ValueError(
                f"routes: {route.get('path')} rewrites the path in a way Path at server cannot "
                "show: it strips less than the route's own path, or adds a prefix in front of it"
            )
        columns["route_server"].append(server)
        columns["route_location"].append(str(redirect.get("location", "") or ""))
        columns["route_status"].append(str(redirect.get("status", "") or "301"))
        columns["route_keep"].append("yes" if redirect.get("keep_path") is True else "")
    pools = [{"key": keys[name], **_pool_fields(_sub(backends, name), name)} for name in further]
    return {"first": first, **default, **columns, "pools": pools}


def _with_routes_in_form_order(data: Any) -> Any:
    """The stored object's routes as the form writes them: `/` first, the rest by path (B578).

    The order is the author's and carries no meaning - the generator decides
    it (`order_routes`). So are the model's defaults, said or not: `match:
    prefix`, a redirect's status 301 and its `keep_path: false`. The same
    routes are read as the same. A default the model gains is added here, and
    `test_every_default_the_model_has_opens_in_the_form` counts them.
    """

    if not isinstance(data, Mapping) or not isinstance(data.get("routes"), list):
        return data
    said: list[Any] = []
    for route in data["routes"]:
        if not isinstance(route, Mapping):
            said.append(route)
            continue
        route = {
            key: value for key, value in route.items() if not (key == "match" and value == "prefix")
        }
        if isinstance(route.get("redirect"), Mapping):
            redirect = dict(route["redirect"])
            redirect.setdefault("status", 301)
            if redirect.get("keep_path") is False:
                del redirect["keep_path"]
            route["redirect"] = redirect
        said.append(route)

    def place(route: Any) -> tuple[int, str, str]:
        if not isinstance(route, Mapping):
            return (2, "", "")
        path = _route_path_key(str(route.get("path", "") or ""))
        match = str(route.get("match", "prefix"))
        default = path == "/" and match == "prefix" and "backend" in route
        return (0 if default else 1, path, match)

    first_default = next((route for route in said if place(route)[0] == 0), None)
    ordered = sorted((route for route in said if route is not first_default), key=place)
    return {**data, "routes": ([first_default] if first_default is not None else []) + ordered}


def _ascii(hostname: str) -> str:
    """The name the document keeps: its `xn--` form, as the engine reads it (B517, 9).

    A name with no such form is kept as written, so the engine refuses it in
    its own words.
    """

    try:
        return ascii_hostname(hostname)
    except ValueError:
        return hostname


def _header_edits(written: str, phase: str) -> dict[str, object]:
    """One line per edit, which is how somebody writes these by hand.

    `Name: value` sets, `+Name: value` adds one more field beside any the
    traffic already carries, and `-Name` removes every one. Three shapes rather
    than three text boxes, because the edits belong together and reading them
    in one place is how a contradiction becomes visible.

    A name written twice for the same action is refused with both lines,
    ignoring case: the object holds one value per name and action, and the
    last line used to win without a word (review 26-10-24, 15-09).

    Nothing else here decides whether a name or a value is usable - the engine
    does, and it is the same refusal a hand-written object gets.
    """

    assigned: dict[str, str] = {}
    added: dict[str, str] = {}
    removed: list[str] = []
    seen: dict[tuple[str, str], int] = {}
    for number, line in enumerate(written.splitlines(), 1):
        entry = line.strip()
        if not entry:
            continue
        if entry.startswith("-"):
            action, name, value = "delete", entry[1:].strip(), ""
        else:
            action = "add" if entry.startswith("+") else "set"
            name, separator, value = entry.lstrip("+").partition(":")
            if not separator:
                raise ValueError(
                    f"every {phase} header line must be Name: value, +Name: value or -Name"
                )
            name, value = name.strip(), value.strip()
        first = seen.setdefault((action, name.lower()), number)
        if first != number:
            raise ValueError(
                f"{phase} header lines {first} and {number} both name {name};"
                " write each name once per action"
            )
        if action == "delete":
            removed.append(name)
        else:
            (added if action == "add" else assigned)[name] = value

    edits: dict[str, object] = {}
    if assigned:
        edits["set"] = assigned
    if added:
        edits["add"] = added
    if removed:
        edits["delete"] = removed
    return edits


def unchecked_countries(proxies: Sequence[Proxy]) -> geo.Countries:
    """A stand-in for the countries the objects name (B228).

    The interface has no location database - the engine reads it when it
    publishes, and refuses a country it does not know there. The check and the
    preview show the rules, which name each country's file; the file's networks
    are never shown, so the placeholder only lets the generator write them.
    """

    return geo.Countries(
        stamp="unchecked",
        networks={country: ("192.0.2.0/32",) for country in countries_named(proxies)},
    )


def vip_sources(vips: Mapping[str, Any]) -> dict[str, str]:
    """Each VIP's own source address, by VIP name.

    The source a site leaves from when it names none of its own is a property of
    the VIP - what an ADC calls the SNIP - so the form cannot show it until it
    knows which VIP was chosen. Carried as a map for exactly that: the page
    renders the chosen one and swaps it when the choice changes.
    """

    return {name: str(getattr(value, "source", "") or "") for name, value in vips.items()}


def named_addresses(addresses: Mapping[str, Any]) -> list[dict[str, str]]:
    """Name and address together, in the one shape the form's options take.

    Carried as a pair rather than as a name the reader has to look up on
    another page. Which address a site is served on is the thing being chosen;
    a list of names asks somebody to remember the mapping, and the mapping is
    exactly what they came here to be sure about.

    An address that has not been read is left empty rather than guessed. The
    option still names the VIP, because the choice is real either way.
    """

    pairs = []
    for name in sorted(addresses):
        value = addresses[name]
        address = getattr(value, "address", value)
        pairs.append({"name": name, "address": str(address or "")})
    return pairs


def choices(cluster: Cluster) -> dict[str, object]:
    """What the form may offer, taken from the cluster rather than invented."""

    return {
        "vips": named_addresses(cluster.vips),
        "vip_sources": vip_sources(cluster.vips),
        "default_vip": cluster.default_vip,
        "default_vip_address": (
            cluster.vips[cluster.default_vip].address if cluster.default_vip in cluster.vips else ""
        ),
        "certificates": sorted(cluster.certificate_ids),
        "certificate_names": {
            name: " ".join(sans) for name, sans in PREVIEW_CERTIFICATE_SANS.items()
        },
        "authorities": sorted(cluster.authority_ids),
        "sources": named_addresses(cluster.sources),
        "networks": sorted(cluster.networks),
        "balances": BALANCE_CHOICES,
        "health_types": CHECK_TYPES,
        "query_types": QUERY_TYPES,
        "health_methods": HEALTH_METHOD_CHOICES,
    }


class Unexpressible(Exception):
    """This object says something the form has no field for.

    Raised rather than opened with the extra parts quietly dropped. An editor
    that showed nine of an object's ten backends and then wrote back what it
    showed would delete the tenth on the first save, and every screen in the
    process would have looked correct.
    """


def _server_lines(servers: Any, backend_name: str) -> str:
    """One `host:port` line per server, with `weight` and `backup` where they stand.

    Written out rather than dropped: a form that showed a standby as an
    ordinary member would turn it into one on the first save, and both screens
    would have looked right. Anything the model grows beyond these three is
    left to the round trip to refuse for the same reason.
    """

    if not isinstance(servers, list):
        raise Unexpressible(f"backends.{backend_name}.servers")
    lines = []
    for server in servers:
        if not isinstance(server, Mapping):
            raise Unexpressible(f"backends.{backend_name}.servers")
        line = f"{server.get('host', '')}:{server.get('port', '')}"
        weight = server.get("weight")
        if weight is not None:
            line = f"{line} weight {weight}"
        lines.append(f"{line} backup" if server.get("backup") is True else line)
    return "\n".join(lines)


#
# The most rules the form posts; the engine's own bound (`MAX_DENY_RULES`).
#
MAX_RULES = MAX_DENY_RULES
RULE_FIELDS = (
    "name",
    "mode",
    "path",
    "match",
    "query",
    "header",
    "header_match",
    "header_value",
    "source",
    "block_for",
)


def _listed(selected: Any) -> list[str]:
    if not isinstance(selected, (list, tuple)):
        return []
    return [str(name) for name in selected if str(name).strip()]


def _entries(text: str) -> list[str]:
    return [entry.strip() for entry in text.replace(",", "\n").split() if entry.strip()]


def access_rules(form: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The form's deny rules as one mapping each, in page order (Fas 21).

    Read from the parallel lists the page posts. A list shorter than the
    index reads as empty for that rule rather than raising: the document built
    from it is checked by the engine, which says what is missing.
    """

    def column(name: str) -> list[str]:
        value = form.get(f"rule_{name}", ())
        return [str(item) for item in value] if isinstance(value, (list, tuple)) else []

    indexes = column("index")
    columns = {name: column(name) for name in RULE_FIELDS}
    methods = column("methods")
    negated = set(column("negate"))
    rules: list[dict[str, Any]] = []
    for position, index in enumerate(indexes):
        rule: dict[str, Any] = {
            name: (values[position] if position < len(values) else "")
            for name, values in columns.items()
        }
        # Fragments and the header value go to the engine as they were typed: it
        # decides per match what an edge space means (`prefix: "Bearer "` is a
        # real condition), and it says so when it refuses one.
        for key in RULE_FIELDS:
            if key not in ("query", "header_value") and not (
                key == "path" and rule["match"] == "contains"
            ):
                rule[key] = rule[key].strip()
        rule["index"] = index
        rule["methods"] = [
            entry.partition(":")[2] for entry in methods if entry.partition(":")[0] == index
        ]
        rule["negate"] = index in negated
        rule["summary"] = _rule_summary(rule)
        rules.append(rule)
    return rules


def _rule_summary(rule: Mapping[str, Any]) -> str:
    """The line a folded rule shows: its conditions, in the order they are written."""

    parts = []
    if rule["path"] and rule["match"] == "contains":
        parts.append(f"path contains {rule['path']}")
    elif rule["path"]:
        parts.append(f"{rule['path']}{' exactly' if rule['match'] == 'exact' else ''}")
    if rule["methods"]:
        parts.append(", ".join(rule["methods"]))
    if rule["query"]:
        parts.append(f"query contains {rule['query']}")
    if rule["header"] and rule["header_match"] == "present":
        parts.append(f"{rule['header']} is present")
    elif rule["header"]:
        parts.append(f"{rule['header']} {rule['header_match'] or 'equals'} {rule['header_value']}")
    if rule["source"]:
        parts.append(f"{'not ' if rule['negate'] else ''}from {rule['source']}")
    return " · ".join(parts) or "No condition"


def _rule_document(rule: Mapping[str, Any]) -> dict[str, Any]:
    document: dict[str, Any] = {"name": rule["name"], "mode": rule["mode"] or "log"}
    if rule["path"]:
        document["path"] = rule["path"]
        if rule["match"] and rule["match"] != "prefix":
            document["match"] = rule["match"]
    if rule["methods"]:
        document["methods"] = sorted(rule["methods"])
    if rule["query"]:
        document["query"] = {"contains": rule["query"]}
    if rule["header"]:
        match = rule["header_match"] or "equals"
        document["header"] = {
            "name": rule["header"],
            match: True if match == "present" else rule["header_value"],
        }
    sources = _entries(rule["source"])
    if sources:
        document["source"] = sources
    if rule["negate"]:
        document["source_negate"] = True
    if document["mode"] == "block":
        #
        # An empty time is refused in the words of the object's own *Block for*,
        # rather than read as a third meaning of "no time".
        #
        if not str(rule.get("block_for") or "").strip():
            raise ValueError(
                f"Block for needs a time, such as 30m (rule {rule['name'] or 'without a name'})"
            )
        document["block_for"] = str(rule["block_for"]).strip()
    return document


LIMIT_FIELDS = ("path", "match", "requests", "window")


def path_limits(form: Mapping[str, Any]) -> list[dict[str, str]]:
    """The form's path limits as one mapping each, in page order (B520).

    Read from the parallel lists the page posts, as `access_rules` reads the
    rules; a list shorter than the others reads as empty for that row, and the
    engine says what is missing.
    """

    def column(name: str) -> list[str]:
        value = form.get(f"limit_{name}", ())
        return [str(item) for item in value] if isinstance(value, (list, tuple)) else []

    columns = {name: column(name) for name in LIMIT_FIELDS}
    rows = max((len(values) for values in columns.values()), default=0)
    limits: list[dict[str, str]] = []
    for position in range(rows):
        limit = {
            name: (values[position].strip() if position < len(values) else "")
            for name, values in columns.items()
        }
        limit["match"] = limit["match"] or "prefix"
        limit["summary"] = limit_summary(limit)
        limits.append(limit)
    return limits


def limit_summary(limit: Mapping[str, str]) -> str:
    """The line a folded limit shows beside its path."""

    return f"{limit['match']} · at most {limit['requests'] or '?'} per {limit['window'] or '?'}"


def _limit_document(limit: Mapping[str, str]) -> dict[str, Any]:
    requests = limit["requests"]
    if not is_digits(requests):
        raise ValueError(
            f"the path limit on {limit['path'] or 'a path'} needs a number of requests"
        )
    document: dict[str, Any] = {"path": limit["path"]}
    if limit["match"] == "exact":
        document["match"] = "exact"
    document["max_requests"] = int(requests)
    document["window"] = limit["window"]
    return document


def _limit_fields(data: Mapping[str, Any]) -> dict[str, list[str]]:
    """`path_limits` as the form's four lists."""

    columns: dict[str, list[str]] = {f"limit_{name}": [] for name in LIMIT_FIELDS}
    limits = data.get("path_limits")
    for raw in limits if isinstance(limits, list) else []:
        limit = raw if isinstance(raw, Mapping) else {}
        columns["limit_path"].append(str(limit.get("path", "") or ""))
        columns["limit_match"].append(str(limit.get("match", "prefix") or "prefix"))
        columns["limit_requests"].append(str(limit.get("max_requests", "") or ""))
        columns["limit_window"].append(str(limit.get("window", "") or ""))
    return columns


def _with_normalised_limits(data: Any) -> Any:
    """The stored object with `match: prefix` left unsaid in its path limits, as the form writes it."""

    if not isinstance(data, Mapping) or not isinstance(data.get("path_limits"), list):
        return data
    limits = [
        {key: value for key, value in limit.items() if (key, value) != ("match", "prefix")}
        if isinstance(limit, Mapping)
        else limit
        for limit in data["path_limits"]
    ]
    return {**data, "path_limits": limits}


def _with_ascii_hostnames(data: Any) -> Any:
    """The stored object with its hostnames in their `xn--` form, the one the form shows and saves.

    A file written with `bücher.example.com` means the same name to the engine,
    which reads it as `xn--bcher-kva.example.com`; the form opens it so. A name
    with no such form is left as written, and the engine's own refusal stands.
    """

    names = data.get("hostnames") if isinstance(data, Mapping) else None
    if not isinstance(names, list):
        return data
    return {
        **data,
        "hostnames": [_ascii(name) if isinstance(name, str) else name for name in names],
    }


def _with_normalised_pool_defaults(data: Any) -> Any:
    """The stored object with a pool's default `http_version` and check `method` left unsaid.

    The engine takes `1.1` and `"1.1"` as one choice and `2` and `"2"` as
    another, and `GET` is the check's method when none is given. The form writes
    none of these defaults, so the same pool is read as the same.
    """

    backends = data.get("backends") if isinstance(data, Mapping) else None
    if not isinstance(backends, Mapping):
        return data
    pools: dict[str, Any] = {}
    for name, pool in backends.items():
        if isinstance(pool, Mapping):
            pool = dict(pool)
            if "http_version" in pool:
                version = str(pool["http_version"])
                if version == "1.1":
                    del pool["http_version"]
                else:
                    pool["http_version"] = version
            health = pool.get("health")
            if isinstance(health, Mapping) and health.get("method") == DEFAULT_HEALTH_METHOD:
                pool["health"] = {k: v for k, v in health.items() if k != "method"}
        pools[name] = pool
    return {**data, "backends": pools}


def _never_blocked(data: Mapping[str, Any]) -> list[str]:
    """The object's `never_blocked`, or the older `dynamic_block.exempt` where it still lives."""

    listed = data.get("never_blocked")
    if not isinstance(listed, list):
        listed = _sub(data, "dynamic_block").get("exempt")
    return [str(entry) for entry in listed] if isinstance(listed, list) else []


def _blocking_fields(data: Mapping[str, Any], networks: Collection[str]) -> dict[str, Any]:
    """`dynamic_block` as the form holds it; the filled-in defaults when there is none."""

    known = set(networks)
    block = _sub(data, "dynamic_block")
    exempt = _never_blocked(data)
    return {
        "block_requests": str(block.get("max_requests", "") or ""),
        "block_errors": str(block.get("max_errors", "") or ""),
        "block_connections": str(block.get("max_new_connections", "") or ""),
        "block_window": str(block.get("window", "") or "") or DEFAULT_ABUSE_WINDOW,
        "block_for": str(block.get("block_for", "") or "") or str(DEFAULTS["block_for"]),
        "block_status": str(block.get("status", "") or "") or str(DEFAULT_BLOCK_STATUS),
        "block_exempt_from": tuple(entry for entry in exempt if entry in known),
        "block_exempt_ranges": "\n".join(entry for entry in exempt if entry not in known),
    }


def _maintenance_fields(data: Mapping[str, Any], networks: Collection[str]) -> dict[str, Any]:
    known = set(networks)
    block = _sub(data, "maintenance")
    listed = block.get("let_through")
    through = [str(entry) for entry in listed] if isinstance(listed, list) else []
    return {
        "maintenance_message": str(block.get("message", "") or ""),
        "maintenance_through_from": tuple(entry for entry in through if entry in known),
        "maintenance_through_ranges": "\n".join(entry for entry in through if entry not in known),
    }


def _groups_first(entries: list[Any], networks: Collection[str]) -> list[Any]:
    """Sources as the form's two boxes give them back: the groups, then the addresses."""

    known = set(networks)
    return [entry for entry in entries if entry in known] + [
        entry for entry in entries if entry not in known
    ]


def _with_sources_in_form_order(data: Any, networks: Collection[str]) -> Any:
    """The stored object with every list of sources as the form writes it.

    A list written by hand may mix groups and addresses, or be there and be
    empty; neither says anything the form does not. `never_blocked` has older
    places to be found in as well (`_with_normalised_blocking`).
    """

    if not isinstance(data, Mapping):
        return data
    result = dict(data)
    if isinstance(result.get("allow_from"), list):
        result["allow_from"] = _groups_first(result["allow_from"], networks)
        if not result["allow_from"]:
            del result["allow_from"]
    for block, key in (
        ("deny_from", "sources"),
        ("maintenance", "let_through"),
        ("waf", "log_only_from"),
    ):
        held = result.get(block)
        if isinstance(held, Mapping) and isinstance(held.get(key), list):
            rest = {name: value for name, value in held.items() if name != key}
            listed = _groups_first(held[key], networks)
            result[block] = {**rest, key: listed} if listed else rest
    return result


def _with_normalised_blocking(data: Any, networks: Collection[str]) -> Any:
    """The stored object with blocking written as the form writes it.

    The engine's defaults left unsaid; the groups never blocked ahead of the
    addresses, as the form's two boxes give them back, at the top of the object
    where `never_blocked` lives rather than in `dynamic_block.exempt`; and a
    block rule that took its time from the object's dynamic blocking saying it.
    """

    if not isinstance(data, Mapping):
        return data
    result = dict(data)
    block = result.get("dynamic_block")
    inherited = DEFAULT_RULE_BLOCK_FOR
    if isinstance(block, Mapping):
        block = dict(block)
        if block.get("window") == DEFAULT_ABUSE_WINDOW:
            block.pop("window")
        if block.get("status") == DEFAULT_BLOCK_STATUS:
            block.pop("status")
        inherited = str(block.get("block_for", "") or "") or inherited
        if "exempt" in block and "never_blocked" not in result:
            result["never_blocked"] = block["exempt"]
        block.pop("exempt", None)
        result["dynamic_block"] = block
    never = result.get("never_blocked")
    if isinstance(never, list):
        result["never_blocked"] = _groups_first(never, networks)
        if not never:
            del result["never_blocked"]
    rules = result.get("deny_rules")
    if isinstance(rules, list):
        result["deny_rules"] = [
            {**rule, "block_for": rule.get("block_for") or inherited}
            if isinstance(rule, Mapping) and rule.get("mode") == "block"
            else rule
            for rule in rules
        ]
    #
    # Denied paths in block mode with no time of their own last as a rule's
    # time does (`proxy_model`), and the form writes that time (B527, PW06). A
    # mode left unsaid is `log`, which the form writes too.
    #
    paths = result.get("deny_paths")
    if isinstance(paths, Mapping):
        paths = {"mode": "log", **paths}
        if paths.get("mode") == "block" and not paths.get("block_for"):
            paths["block_for"] = inherited
        result["deny_paths"] = {key: value for key, value in paths.items() if value != []}
    return result


def _access_fields(data: Mapping[str, Any], networks: Collection[str]) -> dict[str, Any]:
    """Access rules and limits as the form holds them."""

    known = set(networks)
    denied = _sub(data, "deny_from")
    sources = denied.get("sources")
    sources = [str(entry) for entry in sources] if isinstance(sources, list) else []
    fields: dict[str, Any] = {
        "deny_from": tuple(entry for entry in sources if entry in known),
        "deny_ranges": "\n".join(entry for entry in sources if entry not in known),
        "deny_mode": str(denied.get("mode", "log") or "log"),
        "max_request_body": str(data.get("max_request_body", "") or ""),
        "max_path_length": str(data.get("max_path_length", "")),
        "max_query_length": str(data.get("max_query_length", "")),
    }
    inherited_block_for = (
        str(_sub(data, "dynamic_block").get("block_for", "") or "") or DEFAULT_RULE_BLOCK_FOR
    )
    paths = _sub(data, "deny_paths")
    lists = paths.get("lists")
    own = paths.get("paths")
    fields.update(
        {
            "deny_path_lists": tuple(str(name) for name in lists)
            if isinstance(lists, list)
            else (),
            "deny_paths": "\n".join(str(path) for path in own) if isinstance(own, list) else "",
            "deny_paths_mode": str(paths.get("mode", "log") or "log"),
            "deny_paths_block_for": str(paths.get("block_for", "") or "") or inherited_block_for,
        }
    )
    columns: dict[str, list[str]] = {f"rule_{name}": [] for name in ("index", *RULE_FIELDS)}
    methods: list[str] = []
    negated: list[str] = []
    rules = data.get("deny_rules")
    for position, raw in enumerate(rules if isinstance(rules, list) else []):
        rule = raw if isinstance(raw, Mapping) else {}
        index = str(position)
        header = _sub(rule, "header")
        match = next((key for key in HEADER_MATCHES if key in header), "equals")
        source = rule.get("source")
        values = {
            "index": index,
            "name": str(rule.get("name", "") or ""),
            "mode": str(rule.get("mode", "log") or "log"),
            "block_for": str(rule.get("block_for", "") or "") or inherited_block_for,
            "path": str(rule.get("path", "") or ""),
            "match": str(rule.get("match", "prefix") or "prefix"),
            "query": str(_sub(rule, "query").get("contains", "")),
            "header": str(header.get("name", "") or ""),
            "header_match": match,
            "header_value": "" if match == "present" else str(header.get(match, "")),
            "source": ", ".join(str(entry) for entry in source) if isinstance(source, list) else "",
        }
        for name, value in values.items():
            columns[f"rule_{name}"].append(value)
        found = rule.get("methods")
        methods += [f"{index}:{method}" for method in (found if isinstance(found, list) else [])]
        if rule.get("source_negate") is True:
            negated.append(index)
    return {
        **fields,
        **columns,
        "rule_methods": methods,
        "rule_negate": negated,
        **_limit_fields(data),
    }


def _header_lines(edits: Any) -> str:
    """The three shapes written back in the order the form documents them."""

    if not isinstance(edits, Mapping):
        return ""
    lines = []
    for name, value in _sub(edits, "set").items():
        lines.append(f"{name}: {value}")
    for name, value in _sub(edits, "add").items():
        lines.append(f"+{name}: {value}")
    removed = edits.get("delete")
    if isinstance(removed, list):
        lines.extend(f"-{name}" for name in removed)
    return "\n".join(lines)


def _sub(value: Any, key: str) -> Mapping[str, Any]:
    """One nested mapping, or an empty one.

    `value` is typed loosely on purpose: it is read out of a stored document,
    where a route may be a string and a backend a list. Requiring a mapping
    here raised `AttributeError` from inside `form_from_document`, which
    catches `ModelError` and `ValueError` - so an object the form could not
    open answered 500 instead of saying it could not be opened.
    """

    if not isinstance(value, Mapping):
        return {}
    nested = value.get(key)
    return nested if isinstance(nested, Mapping) else {}


def form_from_document(document: str, *, networks: Collection[str] = ()) -> dict[str, Any]:
    """The form fields that would produce this stored object.

    The inverse of `build_document`, and checked as one: the fields are read
    out, the document they would produce is built again, and the two are
    compared. A difference means the form cannot say what the file says, and
    the object is refused instead of opened.

    Comparing the round trip is what makes this honest without maintaining a
    list of unsupported shapes beside the form. Such a list is correct on the
    day it is written and silently wrong the first time either side grows a
    field - and the failure it produces is an object edited down to what the
    form happened to know about.

    `networks` are the cluster's group names, needed only to split `allow_from`
    back into the groups it offers and the addresses it takes as text. Splitting
    it by shape instead would put a group whose name looks like an address in
    the wrong box.
    """

    try:
        data = _with_ascii_hostnames(read_document("object", document.encode()))
        form = _form_fields(data, networks)
    except (ModelError, ValueError) as exc:
        raise Unexpressible(str(exc)) from exc

    #
    # `build_document` refuses shapes of its own - a server line that is not a
    # host and port, a redirect with half its fields. A stored object that
    # trips one of them is one the form cannot open, which is the same answer
    # the comparison below gives, so it is reported the same way.
    #
    try:
        rebuilt = read_document("object", build_document(form).encode())
    except (ModelError, ValueError) as exc:
        raise Unexpressible(str(exc)) from exc
    difference = _first_difference(
        _with_normalised_blocking(
            _with_sources_in_form_order(
                _with_normalised_limits(
                    _with_normalised_waf(
                        _with_normalised_advanced(
                            _with_normalised_pool_defaults(
                                _without_a_redundant_check_protocol(
                                    _with_an_unwritten_check_said(
                                        _with_routes_in_form_order(_without_saved_addresses(data))
                                    )
                                )
                            )
                        )
                    )
                ),
                networks,
            ),
            networks,
        ),
        rebuilt,
    )
    if difference:
        raise Unexpressible(difference)
    return form


def fields_and_rest(document: str) -> tuple[dict[str, Any] | None, dict[str, Any], bool]:
    """What the form can show of a document, and what it cannot, for comparing two of them.

    `form_from_document` answers whether an object may be opened and saved
    again, so it refuses one it cannot say in full. A comparison loses nothing
    by reading what there is: the fields, or None where there are none to read;
    the document's values that the fields do not bring back, by their place in
    it; and whether the routes were among what could be read.
    """

    data = _with_ascii_hostnames(read_document("object", document.encode()))
    stored = _leaves(_without_saved_addresses(data))
    form, routed = None, True
    try:
        form = _form_fields(data, ())
    except (ModelError, ValueError, Unexpressible):
        routed = False
        with contextlib.suppress(ModelError, ValueError, Unexpressible):
            form = _form_fields({**data, "routes": []}, ())
    if form is None or not routed:
        return form, stored, routed
    try:
        form_from_document(document)
    except Unexpressible:
        rebuilt: dict[str, Any] = {}
        with contextlib.suppress(ModelError, ValueError, Unexpressible):
            rebuilt = _leaves(read_document("object", build_document(form).encode()))
        return form, {k: v for k, v in stored.items() if rebuilt.get(k, _NOWHERE) != v}, True
    return form, {}, True


_NOWHERE = object()


def _leaves(value: Any, path: str = "") -> dict[str, Any]:
    """Every value of a document by its place; an empty mapping or list is a value."""

    if isinstance(value, Mapping) and value:
        nested = [(f"{path}.{key}", item) for key, item in value.items()]
    elif isinstance(value, list) and value:
        nested = [(f"{path}[{index}]", item) for index, item in enumerate(value)]
    else:
        return {path: value}
    return {place: leaf for key, item in nested for place, leaf in _leaves(item, key).items()}


def _without_saved_addresses(data: Mapping[str, Any]) -> dict[str, Any]:
    """The object without the addresses saved beside its dns server names (B261).

    The form shows the name and looks it up again when the object is saved, so
    an address is not something the form expresses or loses: it is written
    afresh by `saved_document`.
    """

    copy = dict(data)
    backends = copy.get("backends")
    if not isinstance(backends, Mapping):
        return copy
    pools: dict[str, Any] = {}
    for key, pool in backends.items():
        servers = pool.get("servers") if isinstance(pool, Mapping) else None
        if isinstance(servers, list):
            pool = {
                **pool,
                "servers": [
                    {k: v for k, v in server.items() if k != "address"}
                    if isinstance(server, Mapping)
                    else server
                    for server in servers
                ],
            }
        pools[key] = pool
    copy["backends"] = pools
    return copy


def _pool_fields(backend: Mapping[str, Any], backend_name: str) -> dict[str, Any]:
    """One pool as the form's fields, under their plain names (B578).

    The first pool's are merged into the form; a further pool's become one
    entry of `pools`. One reading for both, as `_pool_document` is one writing.
    """

    health = _sub(backend, "health")
    return {
        "balance": str(backend.get("balance", "") or ""),
        "balance_key": str(backend.get("balance_key", "") or ""),
        "cookie": str(backend.get("cookie", "") or ""),
        "backend": backend_name,
        #
        # No pool at all is no servers: an object whose everything else
        # redirects (B584).
        #
        "servers": _server_lines(backend.get("servers"), backend_name) if backend else "",
        #
        # The backend is read with it: a document that says nothing about the
        # check's protocol on a backend reached over TLS describes a TLS check,
        # and the box has to say so rather than read `http`.
        #
        "health_type": check_type_of(health, str(backend.get("tls", {}).get("verify", "") or "")),
        "health_path": str(health.get("path", "") or ""),
        "health_host": str(health.get("host", "") or ""),
        "health_port": str(health.get("port", "") or ""),
        "health_expect_status": str(health.get("expect_status", "") or ""),
        "health_expect_body": str(health.get("expect_body", "") or ""),
        "health_method": (
            ""
            if health.get("method", DEFAULT_HEALTH_METHOD) == DEFAULT_HEALTH_METHOD
            else str(health.get("method"))
        ),
        "health_send": str(health.get("send", "") or ""),
        "health_expect": str(health.get("expect", "") or ""),
        "health_helo": str(health.get("helo", "") or ""),
        "health_query_name": str(health.get("query_name", "") or ""),
        "health_query_type": str(health.get("query_type", "") or ""),
        "health_must_resolve": bool(health.get("must_resolve")),
        "health_over_tcp": health.get("over_tcp") is not False,
        #
        # Empty when the object does not say, rather than filled in with the
        # default. The three carry HAProxy's own values when nobody writes
        # them, and a form that showed those as if they had been chosen would
        # write them into every object it saved.
        #
        "health_interval": str(health.get("interval", "") or ""),
        "health_fast_interval": str(health.get("fast_interval", "") or ""),
        "health_down_interval": str(health.get("down_interval", "") or ""),
        "health_rise": str(health.get("rise", "") or ""),
        "health_fall": str(health.get("fall", "") or ""),
        "backend_tls": str(_sub(backend, "tls").get("verify", "") or ""),
        "backend_tls_policy": str(_sub(backend, "tls").get("policy", "") or ""),
        "backend_tls_ca": str(_sub(backend, "tls").get("ca", "") or ""),
        "backend_http_version": "2" if str(backend.get("http_version", "")) == "2" else "",
        "max_connections": str(backend.get("max_connections", "") or ""),
        "server_timeout": str(backend.get("server_timeout", "") or ""),
        "slow_start": str(backend.get("slow_start", "") or ""),
    }


def _form_fields(data: Mapping[str, Any], networks: Collection[str]) -> dict[str, Any]:
    listen = _sub(data, "listen")
    backends = _sub(data, "backends")
    #
    # Whatever the object's first backend is called: the one its `/` route
    # sends everything else to, or for tcp its one backend. Reading `web`
    # unconditionally would refuse every object whose backend is named after
    # what it serves, and would refuse it while pointing at a path the file
    # does not contain.
    #
    routing = _route_fields(data)
    first = routing.pop("first")
    #
    # An object whose everything else redirects may have no pool at all
    # (B584): its first pool's fields are then empty, not a pool named `web`.
    #
    backend_name = (
        first if routing.get("default_to") == REDIRECT else first or next(iter(backends), "web")
    )
    backend = _sub(backends, backend_name)
    hsts = _sub(listen, "hsts")
    headers = _sub(data, "headers")
    rate = _sub(data, "rate_limit")
    protocol = str(listen.get("protocol", "") or "")

    hostnames = data.get("hostnames")
    written = [str(entry) for entry in hostnames] if isinstance(hostnames, list) else []

    allowed = data.get("allow_from")
    allowed = [str(entry) for entry in allowed] if isinstance(allowed, list) else []
    groups = [entry for entry in allowed if entry in set(networks)]
    ranges = [entry for entry in allowed if entry not in set(networks)]

    return {
        "name": str(data.get("name", "") or ""),
        "description": str(data.get("description", "") or ""),
        "hostnames": ", ".join(written),
        "protocol": protocol,
        "tcp_port": str(listen.get("port", "") or ""),
        "vip": str(listen.get("vip", "") or ""),
        "source": str(listen.get("source", "") or ""),
        "certificate": str(listen.get("certificate", "") or ""),
        "listen_tls_policy": str(listen.get("tls", "") or ""),
        "redirect_http": listen.get("redirect_http") is True,
        "hsts": bool(hsts),
        #
        # Falls back to the offered lifetime for an object that sends no HSTS.
        # The value only reaches the document when the box is ticked, so a
        # suggestion costs nothing - and the alternative is an empty field that
        # refuses the moment somebody ticks the box beside it.
        #
        "hsts_max_age": str(hsts.get("max_age", "") or "") or str(DEFAULTS["hsts_max_age"]),
        "hsts_subdomains": hsts.get("include_subdomains") is True,
        **_pool_fields(backend, backend_name),
        "proxy_protocol": backend.get("proxy_protocol") == "v2",
        "allow_from": tuple(groups),
        "allow_ranges": "\n".join(ranges),
        "rate_limit": str(
            rate.get("max_new_connections" if protocol == "tcp" else "max_requests", "") or ""
        ),
        "rate_window": str(rate.get("window", "") or ""),
        **_access_fields(data, networks),
        **_blocking_fields(data, networks),
        "maintenance": "maintenance" in data,
        **_maintenance_fields(data, networks),
        "unavailable_message": str(_sub(data, "unavailable").get("message", "") or ""),
        "request_headers": _header_lines(headers.get("request")),
        "response_headers": _header_lines(headers.get("response")),
        **routing,
        #
        # Text only. Anything else is left out here, so the round trip finds the
        # difference and the object is refused rather than saved without it.
        #
        "advanced": data["advanced"] if isinstance(data.get("advanced"), str) else "",
        "handwritten_pool": pool_written_by_hand(backend),
        **waf_fields(data, networks),
    }


def _with_normalised_waf(data: Any) -> Any:
    """The stored object with `waf` written out as the form writes it.

    Defaults left unsaid, an unquoted `off`, exception paths in another order:
    the same settings, and no reason to refuse the object.
    """

    if not isinstance(data, Mapping) or "waf" not in data:
        return data
    block = canonical_waf(data["waf"])
    rest = {key: item for key, item in data.items() if key != "waf"}
    return rest if block is None else {**rest, "waf": block}


def _with_normalised_advanced(data: Any) -> Any:
    """The stored object with its advanced config as the engine would store it.

    A file written by hand may end a line in blanks or carry no final newline,
    and the form writes the text back normalised. That is one change to the
    text, made the same way `haprion-objects` makes it, and not a reason to
    refuse the object.
    """

    if not isinstance(data, Mapping) or not isinstance(data.get("advanced"), str):
        return data
    return {**data, "advanced": normalise_advanced(data["advanced"])}


def _with_an_unwritten_check_said(data: Any) -> Any:
    """The stored object with a pool that names no check given the model's own, `disabled`.

    The form always writes the check, and a pool written by hand without one -
    a syslog pool whose receivers nobody checks, say (Fas 19b B4) - is the same
    pool to the engine. Read as the same, so the form opens it; the next save
    writes `type: disabled` out, and the object means what it meant.

    Not a pool the advanced config writes (B224): that is `servers: []` and
    nothing else, on both sides.
    """

    if not isinstance(data, Mapping):
        return data
    backends = data.get("backends")
    if not isinstance(backends, Mapping):
        return data
    said = {
        name: (
            {**backend, "health": {"type": "disabled"}}
            if isinstance(backend, Mapping) and "health" not in backend and backend.get("servers")
            else backend
        )
        for name, backend in backends.items()
    }
    return {**data, "backends": said}


def _without_a_redundant_check_protocol(data: Any) -> Any:
    """The stored object with a check protocol that only repeats the backend removed.

    The document has three states for `health.tls` and the form's Type box has
    two answers per kind, which cannot round-trip on its own: `tls: true` on a
    backend already reached over TLS and no `tls` at all are the same check, said
    twice.

    They are the same *configuration* too, which is why this is a normalisation
    and not a loss. Measured on 3.4.4, 2026-09-05: a server line carrying `ssl`
    and a backend carrying `http-check connect ssl` answers `L7OK 200`, and so
    does the same backend without the line - the backend's own TLS is what the
    check inherits either way. So does every check the generator writes, whose
    connection is the server line's (26-12-24). So the redundant word is dropped on the next
    save, and the object means exactly what it meant.

    Only the redundant direction. `tls: false` on a TLS backend is `no-check-ssl`
    and says something the backend does not, and `tls: true` on a plain backend is
    the check speaking TLS where the backend does not - both are kept.
    """

    if not isinstance(data, Mapping):
        return data
    backends = data.get("backends")
    if not isinstance(backends, Mapping):
        return data
    cleaned = dict(data)
    cleaned_backends = {}
    for name, backend in backends.items():
        health = _sub(backend, "health")
        backend_is_tls = bool(_sub(backend, "tls"))
        if backend_is_tls and health.get("tls") is True:
            trimmed = {key: value for key, value in health.items() if key != "tls"}
            cleaned_backends[name] = {**backend, "health": trimmed}
        else:
            cleaned_backends[name] = backend
    cleaned["backends"] = cleaned_backends
    return cleaned


def _first_difference(stored: Any, rebuilt: Any, path: str = "") -> str:
    """The first place the round trip did not reproduce the stored object.

    Compared as data rather than as text. The two documents come from the same
    serialiser, but key order and formatting are the author's and carry no
    meaning - refusing an object because somebody wrote `backends` above
    `routes` would be this module mistaking its own habits for the schema.

    The path is returned rather than the value at it. It is enough to say which
    part of the object the form has no field for, and it keeps a refusal from
    quoting an object's own contents back onto a page.
    """

    if isinstance(stored, Mapping) or isinstance(rebuilt, Mapping):
        left = stored if isinstance(stored, Mapping) else {}
        right = rebuilt if isinstance(rebuilt, Mapping) else {}
        for key in list(left) + [key for key in right if key not in left]:
            if key not in left or key not in right:
                return f"{path}.{key}".lstrip(".")
            found = _first_difference(left[key], right[key], f"{path}.{key}".lstrip("."))
            if found:
                return found
        return ""
    if isinstance(stored, list) or isinstance(rebuilt, list):
        written = stored if isinstance(stored, list) else []
        produced = rebuilt if isinstance(rebuilt, list) else []
        if len(written) != len(produced):
            return path or "the proxy"
        for index, (one, other) in enumerate(zip(written, produced, strict=True)):
            found = _first_difference(one, other, f"{path}[{index}]")
            if found:
                return found
        return ""
    return "" if stored == rebuilt else (path or "the proxy")
