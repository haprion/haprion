"""Proxy objects in, HAProxy configuration out.

This is the generator. It takes the objects the application writes under
`managed/proxies/` and produces the files that go under `managed/generated/`,
and it is the only place in the system that knows HAProxy's configuration
language. Everything it emits is decided here and nowhere else: the matching
rules come from `route_match`, the stable names from `guid`, and the shape of
the input from `proxy_model`.

**One shared frontend, many backend files.** A frontend owns its listening
port, and two frontends on one port do not fail loudly - HAProxy binds with
SO_REUSEPORT, both come up, and the kernel splits new connections between them
at random, which is worse than a crash because nothing reports it. So every
object's routing goes into one generated frontend per protocol, and each object gets its own file holding only its backends. It is
the same shape as a content switching virtual server in front of a set of load
balancing virtual servers: one thing owns the address, many things sit behind
it.

The per-object files all share the number `1001`, deliberately. Sorting inside
the band is alphabetical and backends have no meaningful order between them, so
nothing has to hand out numbers - and adding an object therefore cannot renumber
the objects that were already there.

Every generated file is self-contained: mode, timeouts and options are written
out rather than inherited from a `defaults` section in `core/`. A generated file
whose behaviour depends on a file somebody else maintains is a file that changes
meaning without being regenerated.
"""

from __future__ import annotations

import dataclasses
import re
from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import NamedTuple

from haprion import (
    address_ranges,
    crs,
    dnsdist_config,
    geo,
    ipvs_config,
    rsyslog_forward,
    tls_policy,
    unseen,
)
from haprion import advanced as advanced_config
from haprion.certificates import AUTHORITY_DIRECTORY
from haprion.check_policy import check_speaks_tls, only_greets
from haprion.cluster_settings import NOTHING as NO_SETTINGS
from haprion.cluster_settings import AcmeChallenge, ClusterSettings, LogTarget, Metrics
from haprion.config import AbuseProtection, ConfigError, UnknownHost, Vip
from haprion.guid import (
    backend_guid,
    frontend_guid,
    listener_guid_prefix,
    redirect_suffixes,
    server_cookie,
    server_guid,
)

#
# Not defined here. The lists, and where they came from, live in `tls_policy` -
# a cluster's own `core/haproxy.cfg` carries the same Mozilla recommendation,
# and the two had already drifted apart by one cipher before there was one
# place to point at.
#
from haprion.path_lists import Patterns, map_file_name
from haprion.proxy_model import (
    DEFAULT_DOWN_INTERVAL,
    DEFAULT_FAST_INTERVAL,
    OUTSIDE_HAPROXY,
    OWN_PORT,
    REDIRECT_FOLLOW_LIMIT,
    URL_PLACEHOLDER,
    VPATCH_TAG,
    WAF_APPLICATIONS,
    WAF_KEYED_FIELDS,
    WAF_PATH_ANY,
    AccessRule,
    Advanced,
    Backend,
    DynamicBlock,
    Health,
    Hsts,
    PatchException,
    PathLimit,
    Proxy,
    Route,
    Server,
    Waf,
    WafException,
    advanced_authority_files,
    answers_for,
    block_minutes,
    certificate_uses,
    is_range,
    is_wildcard,
    path_is_every_path,
    server_name,
    waf_counter_numbers,
    wildcard_expression,
    wildcard_matches,
)
from haprion.release_layout import CRT_LIST_TARGET, TLS_TARGET
from haprion.reservations import NOTHING_RESERVED, Reservations
from haprion.route_match import order_routes, redirect_hop, select
from haprion.tls_policy import (
    BACKEND_POLICIES,
    BUILT_IN_PROFILES,
    TLS_POLICIES,
    TlsProfile,
    profile_named,
    profile_terms,
    serves_key,
)
from haprion.traffic_stream import HAPROXY_CHROOT, TRAFFIC_LOG_SOCKET

#
# Marks everything this module writes. A generated section can then never
# collide with a handwritten one in `core/` or `manual/`, and anybody reading
# `show stat` on a node can tell at a glance which half of the configuration a
# name came from.
#
PREFIX = "mgd"

#
# The ACL naming the addresses whose forwarded headers are believed. One per
# frontend and named for the whole layer rather than for an object, because
# the question it answers - who is allowed to say where a request came from -
# belongs to the cluster and not to any site on it.
#
TRUSTED_ACL = f"{PREFIX}-trusted-proxy"
#
# The visitor's address behind a trusted proxy (`_visitor_rules`), for the
# traffic record and the WAF engines. Not `txn.client`, the access rules' own:
# that one is empty when the proxy names nobody, so that no list matches it,
# and a log must name what it saw.
#
VISITOR = "var(txn.visitor)"
NOT_LOGGED_ACL = f"{PREFIX}-not-logged"


#
# How many source addresses one table keeps counters for. A bound, not an
# allocation: HAProxy takes memory per entry as addresses arrive (measured on
# 3.4.6, 26-10-10: forty empty tables of 1m cost under a megabyte).
#
ABUSE_TABLE_SIZE = "1m"
#
# Keyed `ipv6`, which holds an IPv4 address as `::ffff:a.b.c.d` and answers to
# it written plainly. `ip` keeps only an IPv6 address's last 32 bits - `::1`
# became the key `0.0.0.1` (measured on 3.4.6, 26-10-10) - so every IPv6
# visitor whose address ended the same shared one count, and one block.
#
TABLE_KEY = "ipv6"
#
# The section the nodes share their stick tables in (B270). Every table the
# generator writes names it when the cluster has turned sharing on.
#
PEERS_SECTION = f"{PREFIX}-peers"

#
# The stick counter an object's own rate limit tracks on. Not 0, which the
# cluster's abuse brake holds in the frontend; see `_rate_lines`.
#
RATE_COUNTER = 1
#
# Dynamic blocking's two slots (B271): the address is counted on the fourth and
# marked on the fifth, past the cluster's brake, the rate limit and the one the
# advanced text may use. HAProxy's default is three slots, so a cluster with it
# needs `tune.stick-counters 5` in its core (`stick_counters_problem`).
#
BLOCK_COUNT_COUNTER = 3
BLOCK_MARK_COUNTER = 4
#
# Path limits count on the sixth slot (B520), past them all - sharing the rate
# limit's would have taken a limited path's requests off the object's count -
# so a cluster with them needs `tune.stick-counters 6`.
#
PATH_LIMIT_COUNTER = 5
BLOCK_RULE = "dynamic-block:deny"
#
# Which limit placed a block (B424) - more exactly, which last renewed it: every
# request over a limit writes it again, and a limit may replace `manual`. The number the blocked table keeps in its
# `gpt(1)` beside the mark, and the rule name the refused request's traffic
# record carries - `dynamic-block/<reason>:deny`, so the `:deny` ending and
# the part before the colon keep reading as they did. 0 is an entry the old
# configuration placed, which says nothing and is logged as `BLOCK_RULE`.
#
BLOCK_REASONS = {1: "requests", 2: "errors", 3: "connections", 4: "manual", 5: "rule", 6: "paths"}
BLOCK_REASON_BY_NAME = {name: code for code, name in BLOCK_REASONS.items()}

FRONTEND_FILE = "1000-frontends.cfg"
#
# What applies to the whole cluster rather than to an object (Fas 15, B209):
# the rings that carry the traffic log to external receivers, and the metrics
# exporter. Sorts before the frontends; HAProxy resolves a ring by name after
# reading everything, so the order is not load-bearing (measured 2026-09-29).
#
CLUSTER_FILE = "1000-cluster.cfg"
METRICS_FRONTEND = f"{PREFIX}-metrics"
METRICS_IDENTITY = "cluster-metrics"
#
# The HTTP-01 challenge path, which is the manager's to answer (PL17). The
# condition inside each http frontend is named after it; the backend that
# reaches the manager is one per VIP (`_challenge_backend_name`).
#
ACME_CHALLENGE = f"{PREFIX}-acme-challenge"
OBJECT_BAND = "1001"

#
# The WAF engine (Fas 21 del B, B229-B233). Coraza SPOA runs beside HAProxy on
# every node, on loopback, and reads `coraza.yaml` from the release's `waf/`,
# which the node links at /etc/haproxy/waf as it does `maps/`. The port is
# part of the node-side contract like that directory: the node's deploy reads
# it back out of `coraza.yaml` to confirm the engine listens.
#
WAF_FILE = "1000-waf.cfg"
WAF_DIRECTORY = "/etc/haproxy/waf"
WAF_ENGINE_PORT = 9520
WAF_BACKEND = f"{PREFIX}-waf-engine"
#
# HAProxy 3.4's SPOE error code for a request whose client left while the
# engine's answer was pending (`INTERRUPT` in flt_spoe.c; SPOE.txt still lists
# the old table), and the rule name the traffic record gets for it (26-11-01).
#
SPOE_INTERRUPT = 4
WAF_INTERRUPTED = "waf-engine/interrupted"
# The rule HAProxy writes on a record only an observed WAF level found something in (B557).
WAF_OBSERVED = "crs:observe"
WAF_IDENTITY = "cluster-waf"
WAF_SPOE_ENGINE = "coraza"
WAF_SPOE_GROUP = "coraza-req"
#
# The one name the engine takes a request under. A message called anything else
# it passes over without an error or an answer, and the request with it
# (measured 26-12-22), so both engines' files use it.
#
SPOE_MESSAGE = "coraza-req"
#
# The engine's answer to a name it does not know. An object's application is
# named after the object, which cannot begin with `_`; a HAProxy process still
# finishing connections after a reload may name an object that has just been
# removed, and the engine stops on an unknown name unless a default exists.
# The default inspects nothing - the object it would have inspected is gone.
#
WAF_UNKNOWN_APPLICATION = "_unknown"
#
# Virtual patching (B618, B628): the same kind of engine in a process of its
# own, so that its rules can be replaced several times a day without the rule
# set being compiled again, and so that one of the two going down leaves the
# other. Its names are its own throughout - the SPOE engine, and with it the
# `txn.vpatch.*` variables; the backend; the port. The rules are not part of
# the release: the node fetches them beside its blocklists, and a pattern that
# matches nothing is a warning in the engine, not an error.
#
VPATCH_RULES = "/etc/haproxy/vpatch"
VPATCH_ENGINE_PORT = 9522
VPATCH_BACKEND = f"{PREFIX}-vpatch-engine"
VPATCH_SPOE_ENGINE = "vpatch"
VPATCH_SPOE_GROUP = "vpatch-req"
#
# On a record virtual patching gave no answer for. Under `waf-engine`, which
# is the prefix every reader matches an unanswered inspection on.
#
VPATCH_UNANSWERED = "waf-engine/virtual-patching"

#
# Where a node keeps the certificates it may serve. Part of the node-side
# contract rather than a choice this generator makes - `docs/user-manual.md`
# describes the directory, and `candidate_validation` rewrites exactly this
# prefix when it validates a candidate inside a sandbox that has no /etc.
# Changing it here without changing that rewrite would make validation pass
# against certificates the node will never load.
#
NODE_CERTIFICATE_DIR = "/etc/haproxy/certs"

#
# Offered on every TLS listener. HTTP/2 is what a current browser negotiates
# when it is allowed to, and the ordering states the preference; `http/1.1`
# stays for everything that cannot.
#
ALPN = "h2,http/1.1"

#
# What a certificate list is called. Not `.cfg`, and not in `conf.d`: the node
# loads that directory with `-f`, which reads every file in it.
#
CRT_LIST_SUFFIX = ".list"

#
# The V1 defaults from the plan, written into every generated section. `tunnel`
# is what makes a WebSocket upgrade survive without a separate switch in the
# interface: an upgraded connection stops being a series of requests, and the
# client and server timeouts would otherwise close it while it is idle and
# healthy. It belongs in the backend and only there - HAProxy takes the tunnel
# timeout from the backend, and says so about the same line in a frontend:
# "will be ignored because frontend has no backend capability". Measured on
# 3.4.4 on this machine.
#
TIMEOUT_CONNECT = "5s"
TIMEOUT_CLIENT = "50s"
TIMEOUT_SERVER = "50s"
TIMEOUT_TUNNEL = "1h"

#
# How a single failed connection attempt is answered. Both are written out
# rather than inherited, and only one of them changes anything.
#
# `retries 3` is HAProxy's own default made visible - measured on 3.4.4 on this
# machine, where a request to a dead pool logs three retries before it gives
# up. It applies to connection attempts, so nothing is ever sent twice: a
# request that reached the server is not retried.
#
# `option redispatch` is the one that matters, and it is off by default. Without
# it, every retry goes back to the same server that just refused the
# connection, so a pool of two with one dead server answers every other request
# with 503. Measured the same way on the same machine: `503 200` alternating
# without it, four requests out of four served with it. It also breaks cookie
# persistence when the server a visitor is stuck to is gone, which is the whole
# point - a lost session beats a dead site.
#
RETRIES = 3

#
# Whether a change in what this generator writes must reach the nodes (B493).
# Raised by the release whose generator writes something the nodes would do
# differently - a directive, a check, a limit; left where it is when only how
# the files read changes, such as the order of lines HAProxy runs in its own
# order anyway. Every publish records it in the version's manifest, and a
# regeneration that finds other files names the difference a required update
# only when the published version's level is lower. A version without the
# record was written at level 1. The golden files' digest is held to the level
# (`tests/test_generator_level.py`): output that changes fails there until the
# level has been decided.
#
#
# 2 (1.3.0, B523): every http frontend sends X-Request-ID and writes the request
# ID and the client's TLS and HTTP version in the traffic record.
#
# 3 (B525): a deny rule's block lives in a table of its own time and answers
# 403, apart from the object's dynamic block.
#
# 4 (1.3.2, B534): a path the rules cannot read - a `%` that does not decode -
# is refused, where it passed every path rule, limit and the dot-segment test.
#
# 5 (B548, 26-12-04): every backend has a GUID again, so a pool's own counters
# are carried across a reload on HAProxy 3.4.8 and newer; the fallback and
# HTTP-01 challenge backends and their server have one for the first time.
#
# 6 (B570, B571, B575, B576, B587): a generated `global` with the DH parameters, so
# the TLS 1.2 list's DHE ciphers are offered; a record for each connection that
# fails before a request; a connection that sends nothing is neither answered nor
# logged; an object in `mode: log` lets a request through when the engine does
# not answer, whatever `on_engine_error` says.
#
# 8 (26-12-23): a host name on several ports in one pool gives every port its
# address, where a cluster with a resolvers section gave it to the first only.
#
# 9: behind a trusted proxy the traffic record carries the visitor's address
# (`visitor`), and the WAF engines are given it, where both had the proxy's. A
# cluster that trusts no proxy is written as before. And the WAF engines refuse
# an upload whose file name the rules would not see (190007, 190016).
#
# 10 (26-12-24): the generated `global` names HAProxy's chroot where the traffic
# is logged and nothing handwritten does.
#
# 11 (26-12-25): the session cookie holds a value of the server's own, where it
# held the row's name; and an address a blocklist holds is recorded with the
# list's name.
#
GENERATOR_LEVEL = 11

# A second, opt-in stream. The ordinary `option httplog` output is deliberately
# untouched: this profile applies only to the additional per-frontend log
# target. `%HPO` is the path alone: no query string, and no scheme or host
# either. `%HP` also drops the query, but under HTTP/2 it is the absolute
# URI - measured on 3.4.4: `http://host/h2path` for an h2 request, `/h1path`
# for the same request over HTTP/1.1. HAProxy owns JSON quoting for every
# string value through `+json`.
#
# `format local` is HAProxy's default, RFC3164 without the hostname field, and
# it is what the ordinary `option httplog` stream already speaks. Naming
# `rfc3164` instead makes HAProxy insert a hostname before the tag, and
# rsyslog's local-socket reader does not parse hostnames: it took `localhost`
# as the program name, matched no rule, and the record fell through into
# /var/log/syslog. Measured on a node and against a real rsyslogd.
#
# `%rt` is not decoration. rsyslog ships with `$RepeatedMsgReduction on`, which
# silently collapses consecutive byte-identical messages into one - measured on
# a node: three sends, one line written. Without a field that differs per
# request, two identical requests inside the same second with identical timings
# and byte counts become one traffic record, and nothing anywhere says a record
# was dropped. The per-process request counter makes every record distinct, and
# is a useful ordering key on its own.
TRAFFIC_LOG_PROFILE = f"{PREFIX}-traffic-json"
#
# What a client chooses is cut in the frontend before the record is written, as
# bytes: the method and the path of the request line, and the Host header. The
# record then has a largest size, and `TRAFFIC_LOG_LENGTH` is the room for it
# (a test builds that record from the format below). The collector cuts the
# same fields at its columns; a record HAProxy had cut in the middle of its JSON
# was one it could not read, and the request was missing from the traffic log
# (review 2026-11-05, T01). A request line HAProxy accepts has no control
# character in it, and a path or host in HTTP/2 can still carry a byte that is
# no UTF-8, which the JSON encoder writes as six bytes (measured 2026-11-05).
#
TRAFFIC_METHOD_BYTES = 16
TRAFFIC_HOST_BYTES = 253
TRAFFIC_PATH_BYTES = 512
#
# HAProxy's `len` for the line, and rsyslog's default `maxMessageSize`, which
# is the same 8192, takes no more.
#
TRAFFIC_LOG_LENGTH = 8192
#
# The request ID (B517 p. 1, B523): one per request, in the record and in the
# header the backend receives, so a line in the application's own log and a
# row in the traffic log can be found from each other. Generated as UUID
# version 7, which sorts by the millisecond it was made and needs nothing shared
# between nodes to stay unique. An ID that arrives is kept only from a trusted proxy, only when it
# came once - `req.hdr` splits on commas and takes the last part - and only in
# this form; any other is replaced, as a visitor could otherwise choose the ID
# an operator searches for.
#
REQUEST_ID_HEADER = "X-Request-ID"
REQUEST_ID_FORM = r"^[A-Za-z0-9._:=+/-]{1,128}$"
#
# HAProxy's own names in the record, `TLSv1.3` and `2.0`: the client's TLS
# version, empty without TLS, and its HTTP version (B517 p. 6). Measured on
# 3.4.8: QUIC reports `TLSv1.3` and `3.0`.
#
TRAFFIC_TLS_BYTES = 16
#
# What the core's own `log` targets get from a generated frontend, when its
# `global` has one: HAProxy's `httplog` with the path in place of the request
# target, so the query string a site keeps out of the traffic log is kept out
# of the classic one too (B523). Connection errors - a failed TLS handshake, a
# malformed request - keep their own format there; the structured stream
# drops them. A malformed request reads `<BADREQ>` once for each of the three.
#
CLASSIC_LOG_FORMAT = (
    '"%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc '
    '%ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs \\"%HM %HPO %HV\\""'
)
#
# The structured stream goes to a socket of its own, held by the node's traffic
# socket unit and writable by the haproxy account alone. The node's rsyslog
# marks what arrives there as HAProxy's, and only a marked line is forwarded or
# written to the day file: the same tag sent to /dev/log by another local
# account is not (review 2026-10-30, E1). Named by its path on the host, which
# a HAProxy chrooted in /var/lib/haproxy finds too (`traffic_stream`).
#
HTTP_TRAFFIC_LOG_FORMAT = (
    '"%{+json}o %(schema)[int(1)] %(at)Ts %(request)rt %(client)ci '
    "%(method)[var(txn.traffic_method)] "
    "%(host)[var(txn.traffic_host)] %(path)[var(txn.traffic_path)] %(frontend)f %(backend)b "
    #
    # Where the request went, as HAProxy connected (review 26-12-12, A1): `s2`
    # is a place in the pool, which a later change of the pool gives to another
    # machine, so a record read against today's configuration named the wrong
    # one. The address is what it was.
    #
    "%(server)s %(server_address)si %(server_port)sp "
    "%(status)ST %(request_time)TR %(queue_time)Tw "
    "%(connect_time)Tc %(response_time)Tr %(total_time)Ta %(bytes)B "
    #
    # How the session ended, HAProxy's two letters: who ended it and in which
    # state (`--` normally, `CD` a client that went away mid-transfer, `SH` a
    # server that closed before its headers). Two answers without a server's
    # response on 2026-10-31 had nothing else to say which side stopped.
    #
    "%(termination)ts %(rule)[var(txn.rule)] "
    #
    # The request ID, and how the client spoke (B523).
    #
    f"%(request_id)[var(txn.request_id)] %(tls)[ssl_fc_protocol,bytes(0,{TRAFFIC_TLS_BYTES})] "
    "%(http)[var(txn.traffic_version)] "
    #
    # What the WAF engine found (B233): the CRS rules it matched and the
    # request's anomaly score, exactly as it reported them. Cut at the
    # column's bound; the collector keeps whole rule IDs only.
    #
    "%(waf_rules)[var(txn.coraza.rule_ids),bytes(0,1024)] "
    "%(waf_score)[var(txn.coraza.anomaly_score)] "
    #
    # Why the engine gave no answer, when it gave none: HAProxy's SPOE error
    # code (1 its processing timeout, 256 and up a broken connection; SPOE.txt,
    # `option set-on-error`). `waf-engine` says that it happened; this says
    # which, on the node and at every receiver - one of 129 requests went
    # unanswered on 2026-10-31 and nothing said why. The collector passes over it.
    #
    # HAProxy 3.4 stores the code in a sample typed boolean (flt_spoe.c), which
    # text prints as the number and `%{+json}` writes as `true` - what the
    # nodes logged on 2026-10-31. `lower` turns it into its digits (a boolean
    # casts to a string as its number) and `add(0)` back into an integer typed
    # as one; `add(0)` alone keeps the boolean's type (sample.c's cast table).
    #
    "%(waf_error)[var(txn.coraza.error),lower,add(0)] "
    #
    # The engine's transaction ID, which it hands back to HAProxy: the same ID
    # its own log puts on every rule it matched, so the WAF page can tell what
    # was found in this request (migration 0052, B234).
    #
    "%(waf_id)[var(txn.coraza.id),bytes(0,96)] "
    #
    # The same from virtual patching (B628): the rule that met the request -
    # one, since the engine stops at the first - its error code, and its
    # transaction ID.
    #
    "%(vpatch_rule)[var(txn.vpatch.ruleid)] "
    "%(vpatch_error)[var(txn.vpatch.error),lower,add(0)] "
    '%(vpatch_id)[var(txn.vpatch.id),bytes(0,96)]"'
)
#
# Which node wrote the record, in the record (B287). One line per request now
# serves the node's own file and every external receiver: rsyslog writes it
# and forwards it (B286). The syslog header cannot carry the node:
# `log-send-hostname` is global and would put the host name into `core/`'s own
# `log /dev/log` lines too, the form rsyslog's local reader misparses (measured
# 2026-09-29). The collector reads only its own fields and passes over this one.
#
HTTP_TRAFFIC_LOG_FORMAT = HTTP_TRAFFIC_LOG_FORMAT.replace(
    "%(schema)[int(1)] ", "%(schema)[int(1)] %(node)H ", 1
)
#
# The same on a cluster with a trusted proxy, where `client` is the proxy: who
# asked, in a field of its own. The collector stores it as the client, the
# address the access rules and the limits judged; `client` stays what the node
# saw, so a receiver of the stream has both. A cluster that trusts none has the
# record without the field: there the two are one address.
#
TRUSTED_TRAFFIC_LOG_FORMAT = HTTP_TRAFFIC_LOG_FORMAT.replace(
    "%(client)ci ", f"%(client)ci %(visitor)[{VISITOR}] ", 1
)
#
# A connection that failed before it carried a request (B570, B575): a TLS
# handshake that did not complete, or an HTTP request HAProxy could not read.
# Its own record in the same stream, marked `event: error`, so the collector
# keeps it apart from the requests. HAProxy's reason is `fc_err_str`; the TLS
# library's, where it gave one, `ssl_fc_err_str`; an HTTP-level failure has
# neither (`fc_err` 0, "Success") and is told by its status: 400, 408 or 431.
# What the client offered is kept through `tune.ssl.capture-buffer-size` in
# the generated `global`. `ssl_fc_protocol` is not here: it reads TLSv1.3 on a
# connection that never got as far as a hello (measured 26-12-10).
#
ERROR_TRAFFIC_LOG_FORMAT = (
    '"%{+json}o %(schema)[int(1)] %(node)H %(event)[str(error)] %(at)Ts %(client)ci '
    "%(client_port)cp %(frontend)f %(address)fi %(port)fp %(name)[ssl_fc_sni] "
    "%(error)[fc_err_str] %(error_code)[fc_err] %(tls_error)[ssl_fc_err_str] "
    "%(handshake_time)Th %(status)ST %(termination)ts "
    "%(offered_versions)[ssl_fc_supported_versions_bin,hex] "
    '%(offered_ciphers)[ssl_fc_cipherlist_str]"'
)

HEADER = (
    "#",
    "# Generated by Haprion. Do not edit.",
    "#",
    "# This file is rewritten in full every time the objects it comes from are",
    "# published. An edit here survives until the next publication and then",
    "# disappears without a trace in the diff of what was published.",
    "#",
)


@dataclass(frozen=True, slots=True)
class GeneratedLayer:
    """What one generation produced, split by where it has to be written."""

    configuration: dict[str, str]
    """`managed/generated/`, and `conf.d/` on the node. HAProxy loads these."""

    certificate_lists: dict[str, str]
    """`managed/crt-lists/`, and `crt-lists/` on the node. Bind lines name these."""

    map_files: dict[str, str] = field(default_factory=dict)
    """`managed/maps/`, and `maps/` on the node: one network list per country (B228)."""

    tls_files: dict[str, str] = field(default_factory=dict)
    """`managed/tls/`, and `tls/` on the node: the DH parameters the generated `global` reads (B576)."""

    waf_files: dict[str, str] = field(default_factory=dict)
    """`managed/waf/`, and `waf/` on the node: the engine's and SPOE's configuration.

    Empty when no object uses the engine - and then the release carries no
    `waf/`, which is what turns the engine off on the nodes (B230). The rule
    set itself is not generated; the publishing path copies it beside these.
    """

    dns_files: dict[str, str] = field(default_factory=dict)
    """`managed/dns/`, and `dns/` on the node: dnsdist's configuration (B249).

    Empty when no object is dns - and then the release carries no `dns/`,
    which is what stops dnsdist on the nodes.
    """

    rsyslog_files: dict[str, str] = field(default_factory=dict)
    """`managed/rsyslog/`, and `rsyslog/` on the node: the external receivers (B286).

    Empty when the cluster sends its traffic log nowhere - and then the release
    carries no `rsyslog/`, which is what removes the forwarding from the nodes.
    """

    ipvs: str = ipvs_config.HEADER
    """`managed/keepalived/ipvs.conf`: the syslog objects' IPVS virtual servers (B256).

    Always a file, with no virtual server when no object is syslog - which is
    what removes the previous release's from the nodes.
    """

    object_parts: dict[str, dict[str, str]] = field(default_factory=dict)
    """Per object, the four pieces its behaviour is spread across.

    The same bytes as `configuration` and `certificate_lists`, split by which
    object they belong to rather than by which file they land in. A release
    manifest hashes these so two releases can be compared per object, which is
    a question the flat file listing cannot answer: the frontend is shared, so
    a change to one object moves a file every other object also sits in.

    Kept apart for exactly that reason. `listener` holds only what the group
    decides - the bind line, the timeouts, the forwarded and abuse rules - and
    never a sibling's routing, so adding a second site to a VIP does not report
    the first one as changed.
    """


class GeneratorError(ConfigError):
    """A set of objects cannot be turned into configuration.

    A `ConfigError`, so it leaves the publishing path carrying exit code 65 and
    is reported like every other refusal about input.
    """


#
# The port each protocol is served on unless a cluster says otherwise. A
# default rather than a constant: most deployments terminate on the standard
# ports, but a cluster that sits behind something else does not, and a port
# nailed into the generator would be an environment value living in code.
#
PORTS = {"http": 80, "https": 443}


def generate(
    proxies: Sequence[Proxy],
    *,
    vips: Mapping[str, Vip],
    default_vip: str,
    certificates: Sequence[str] = (),
    authorities: Sequence[str] = (),
    resolvers: str | None = None,
    networks: Mapping[str, Sequence[str]] | None = None,
    sources: Mapping[str, str] | None = None,
    unknown_host: UnknownHost | None = None,
    trusted_proxies: Sequence[str] = (),
    abuse_protection: AbuseProtection | None = None,
    reservations: Reservations = NOTHING_RESERVED,
    ports: Mapping[str, int] = PORTS,
    certificate_sans: Mapping[str, Sequence[str]] | None = None,
    allow_certificate_mismatch: bool = False,
    certificate_keys: Mapping[str, str] | None = None,
    traffic_logging: bool = False,
    settings: ClusterSettings = NO_SETTINGS,
    countries: geo.Countries | None = None,
    node_addresses: Sequence[tuple[str, str]] = (),
    held_ports: Mapping[tuple[str, int], Sequence[tuple[str, str | None]]] | None = None,
    rule_definitions: Mapping[int, crs.Definition] | None = None,
    waf_plugins: Mapping[str, crs.Plugin] | None = None,
    blocklists: Collection[str] = (),
    path_lists: Mapping[str, Patterns] | None = None,
    handwritten_chroot: bool = True,
) -> GeneratedLayer:
    """Every file the generated layer consists of.

    The whole layer at once rather than one object at a time, because the
    frontend is shared: what one object routes cannot be decided without
    knowing what the others route. The caller writes the returned mappings and
    deletes anything else it finds in their directories, so an object that was
    removed takes its configuration with it.

    Two mappings and not one, because they land in different places and the
    difference matters: `configuration` is what the node loads with `-f`, and
    `-f` on a directory reads every file in it. A certificate list among them
    would be parsed as configuration and fail the deploy.
    """

    #
    # Behind every field's own validation (B450, X01): the files are lines, so
    # a value holding a line break is more configuration. Every value the
    # generator is handed is looked at here, once, so a field added later with
    # the same gap is stopped too.
    #
    for proxy in proxies:
        _refuse_control_characters(proxy, proxy.name)
    _refuse_control_characters(
        (
            vips,
            networks,
            sources,
            unknown_host,
            trusted_proxies,
            abuse_protection,
            ports,
            settings,
            node_addresses,
            certificates,
            authorities,
            resolvers,
            countries,
        ),
        "the input",
    )
    ordered = sorted(proxies, key=lambda proxy: proxy.name)
    _refuse_duplicate_names(ordered)
    _refuse_shared_hostnames(ordered)
    _refuse_redirect_loops(ordered)
    _refuse_shared_backend_names(ordered)
    _refuse_shared_section_names(ordered)
    _refuse_cache_beyond_the_cluster_s(ordered)
    _refuse_growing_beyond_the_cluster_s(ordered)

    unsupported = [
        proxy
        for proxy in ordered
        if proxy.listen.protocol not in OWN_PORT and proxy.listen.protocol not in ports
    ]
    if unsupported:
        #
        # Refused rather than skipped. Silently generating nothing for an
        # object somebody published would take the site down and report
        # success, which is the one outcome worse than a refusal.
        #
        names = ", ".join(proxy.name for proxy in unsupported)
        raise GeneratorError(
            f"this version generates http, https, tcp, dns and syslog objects; cannot generate: "
            f"{names}"
        )
    _refuse_unknown_certificates(ordered, certificates)
    refuse_unknown_authorities(ordered, authorities)
    if certificate_sans is not None and not allow_certificate_mismatch:
        _refuse_uncovered_hostnames(ordered, certificate_sans)
    tls_profiles = settings.profiles()
    vip_tls = _vip_tls_terms(vips, tls_profiles)
    known_networks: dict[str, Sequence[str]] = dict(networks or {})
    for name in sorted(blocklists):
        if name in known_networks:
            raise GeneratorError(
                f"the group {name} and the blocklist {name} share a name; "
                "rename the group on the Network page"
            )
        known_networks[name] = BlocklistGroup()
    _refuse_unknown_networks(ordered, known_networks)
    _refuse_unknown_path_lists(ordered, path_lists or {})

    known_sources = dict(sources or {})
    everything = [(vip_of(proxy, vips, default_vip), proxy) for proxy in ordered]
    #
    # After placement, not before: a reservation names an address, so the gate
    # cannot ask its question until every object knows which VIP it sits on.
    # Every object, dns included: dnsdist binds its address and port as firmly
    # as HAProxy does, on UDP and TCP both.
    #
    _refuse_reserved(everything, reservations, ports)
    _refuse_udp_conflicts(everything, ports)
    _refuse_http3_without_tls13(everything)
    _refuse_shared_listeners(everything, ports)
    _refuse_held_ports(everything, held_ports or {}, ports)
    #
    # Whatever the mismatch override says: it is about names, and a key the
    # VIP's profile has no TLS 1.2 cipher for is a listener that refuses every
    # TLS 1.2 client, which nobody publishes deliberately (26-12-10).
    #
    if certificate_keys is not None:
        _refuse_unservable_keys(everything, tls_profiles, certificate_keys)
    if settings.metrics is not None:
        _refuse_metrics_port(settings.metrics, reservations)
    if (settings.metrics is not None or settings.peers is not None) and not node_addresses:
        raise GeneratorError(
            "the metrics exporter and shared counters listen on the nodes' own addresses, "
            "and none were given"
        )
    peers = _peers_section(settings, node_addresses, reservations)
    placed = [
        (vip, proxy) for vip, proxy in everything if proxy.listen.protocol not in OUTSIDE_HAPROXY
    ]
    resolving = [
        (vip, proxy, source_of(proxy, vip, known_sources))
        for vip, proxy in everything
        if proxy.listen.protocol == "dns"
    ]
    scrapers = settings.metrics.sources if settings.metrics is not None else ()
    if resolving:
        _refuse_loopback_port(
            dnsdist_config.STATS_PORT, "the DNS listener's statistics", settings, reservations
        )
    #
    # A named dns server is written with the address saved beside it when the
    # object was saved (B252, B261); nothing is looked up here. A name saved
    # without one refuses the publish as any other object that cannot be
    # generated, and says to save the object again or give the address.
    #
    try:
        dns = dnsdist_config.render(
            resolving, known_networks, scrapers, [address for _name, address in node_addresses]
        )
    except dnsdist_config.Unresolved as exc:
        raise GeneratorError(str(exc)) from exc
    try:
        ipvs = ipvs_config.render(
            [(vip, proxy) for vip, proxy in everything if proxy.listen.protocol == "syslog"]
        )
    except ValueError as exc:
        raise GeneratorError(str(exc)) from exc

    listings: dict[str, str] = {}
    shared: dict[str, dict[str, list[str]]] = {}
    files = {
        FRONTEND_FILE: _frontend_file(
            placed,
            ports,
            known_networks,
            unknown_host,
            tuple(trusted_proxies),
            abuse_protection,
            listings,
            shared,
            traffic_logging,
            settings.log_targets,
            PEERS_SECTION if peers else None,
            settings.not_logged_from,
            settings.acme_challenge,
            reservations,
            held_ports or {},
            #
            # dnsdist binds its port on TCP as HAProxy does (26-11-15: a dns
            # object on the challenge's port passed the check).
            #
            [(vip, proxy) for vip, proxy in everything if proxy.listen.protocol == "dns"],
            path_lists=path_lists or {},
            vip_tls=vip_tls,
        )
    }
    serves_tls = any(proxy.listen.protocol == "https" for _vip, proxy in placed)
    structured = traffic_logging or bool(settings.log_targets)
    globals_ = _global_lines(
        serves_tls=serves_tls,
        structured=structured,
        chroot=structured and not handwritten_chroot,
    )
    if settings.metrics is not None or peers or globals_:
        files[CLUSTER_FILE] = _cluster_file(settings, peers, node_addresses, globals_)
    guarded = [proxy for proxy in ordered if proxy.inspected is not None]
    patched = [proxy for proxy in ordered if proxy.patched is not None]
    if guarded:
        _refuse_loopback_port(WAF_ENGINE_PORT, "the WAF engine", settings, reservations)
    if patched:
        _refuse_loopback_port(VPATCH_ENGINE_PORT, "virtual patching", settings, reservations)
    if guarded or patched:
        files[WAF_FILE] = _waf_backend_file(guarded=bool(guarded), patched=bool(patched))
    for vip, proxy in placed:
        files[f"{OBJECT_BAND}-{proxy.name}.cfg"] = _object_file(
            proxy,
            source_of(proxy, vip, known_sources),
            resolvers,
            tuple(trusted_proxies),
            PEERS_SECTION if peers else None,
            known_networks,
        )
    parts = {
        proxy.name: {
            "backends": files[f"{OBJECT_BAND}-{proxy.name}.cfg"],
            "routing": _lines(shared.get(proxy.name, {}).get("routing", [])),
            "listener": _lines(shared.get(proxy.name, {}).get("listener", [])),
            "certificate": _certificate_line(proxy),
        }
        for _, proxy in placed
    }
    parts.update(dns.parts)
    parts.update(ipvs.parts)
    _refuse_long_lines(files)
    return GeneratedLayer(
        configuration=files,
        certificate_lists=listings,
        object_parts=parts,
        map_files={
            **_country_files(ordered, countries),
            **_path_list_files(ordered, path_lists or {}),
        },
        waf_files={
            **_waf_files(guarded, rule_definitions or {}, waf_plugins or {}, bool(trusted_proxies)),
            **_vpatch_files(patched, bool(trusted_proxies)),
        },
        tls_files={tls_policy.DH_PARAMS_FILE: tls_policy.FFDHE2048} if serves_tls else {},
        dns_files=dns.files,
        rsyslog_files=rsyslog_forward.render(settings.log_targets, traffic_logging=traffic_logging),
        ipvs=ipvs.file,
    )


def _refuse_loopback_port(
    port: int, what: str, settings: ClusterSettings, reservations: Reservations
) -> None:
    """A loopback port an engine beside HAProxy takes, which nothing else may.

    The exporter binds its port on every address, loopback included, and a
    reservation is a port the handwritten half binds; either on the engine's
    port would leave one of the two unable to listen.
    """

    if settings.metrics is not None and settings.metrics.port == port:
        raise GeneratorError(f"the metrics port {port} is the port {what} listens on")
    if port in reservations.tcp_ports or any(
        reserved == port for _address, reserved in reservations.tcp_listeners
    ):
        raise GeneratorError(
            f"port {port} is reserved in manual/reservations.yaml, and {what} listens on it"
        )


def _waf_backend_file(*, guarded: bool, patched: bool) -> str:
    """Where HAProxy reaches each engine in use: one SPOP server on loopback.

    Not health-checked, on purpose. A check marks the engine down until it has
    answered twice - measured 2026-10-02: an engine started a moment after
    HAProxy was refused for every request for seconds after it listened. On
    loopback a refused connection is immediate, so without a check a request
    to a stopped engine fails at once (and `on_engine_error` decides), and the
    first request after it is back is inspected.

    At once only with `retries 0`. Without it the backend takes HAProxy's own
    default of 3 and retries the refused connection until the SPOE processing
    timeout runs out: every request waited 0.5 s while the engine was down
    (review 2026-10-04 F4, measured on a node and in 3.4.6 here; with the line,
    0.6 ms down and the same verdicts up).
    """

    engines = []
    if guarded:
        engines.append((WAF_BACKEND, WAF_ENGINE_PORT, "engine"))
    if patched:
        engines.append((VPATCH_BACKEND, VPATCH_ENGINE_PORT, "vpatch"))
    lines: list[str] = []
    for backend, port, identity in engines:
        engine = Server(host="127.0.0.1", port=port)
        lines += [
            "",
            f"backend {backend}",
            f"    guid {_own_backend_guid(backend)}",
            "    mode spop",
            "    retries 0",
            f"    server engine 127.0.0.1:{port} guid {server_guid(WAF_IDENTITY, identity, engine)}",
        ]
    return _lines(HEADER, lines)


#
# The engine's base settings, ahead of the rule set. Coraza's own
# recommendations, less what does not apply here: the request body is read up
# to what HAProxy hands over (its buffer) and a longer one is inspected as far
# as it goes rather than refused; responses are not inspected; nothing is
# written to an audit log. The two body processors make a JSON or XML body
# something the rules can read, also when the type has a mark ahead of it that a
# lenient application reads past. Coraza's own body-parse refusals are left out:
# the CRS judges what a request carries, and a refusal outside its rule range
# would leave no rule ID on the traffic record.
#
WAF_BASE = (
    "SecRuleEngine On",
    "SecRequestBodyAccess On",
    "SecRequestBodyLimit 13107200",
    "SecRequestBodyInMemoryLimit 131072",
    "SecRequestBodyLimitAction ProcessPartial",
    "SecRequestBodyJsonDepthLimit 1024",
    "SecResponseBodyAccess Off",
    "SecAuditEngine Off",
    'SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*(?:application(?:/soap\\+|/)|text/)xml" '
    '"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"',
    'SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/json" '
    '"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
    'SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/[^\\s;,]*[+]json" '
    '"id:200006,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"',
)
#
# The engine's refusals of what it could not read (security review S04). Each
# refuses as the rule set's do: the engine says deny, and `mode` decides.
# HAProxy marks a body it cut on a `large_bodies` path (WAF_BODY_CUT), where
# the operator chose to inspect what fitted, so the half body is not refused
# as unparseable; a client's own copy of the header is removed first. A cut
# upload is also an unfinished multipart body - its closing boundary never
# arrives - and was refused as one until 2026-10-31, every photo upload with it.
#
WAF_BODY_CUT = "x-haprion-body-cut"
WAF_BODY_CUT_RULE = 190001


def _waf_parse(log: str) -> tuple[str, ...]:
    return (
        f"SecArgumentsLimit {crs.ENGINE_ARGUMENTS_LIMIT}",
        f'SecRule REQUEST_HEADERS:{WAF_BODY_CUT} "@streq 1" '
        f'"id:{WAF_BODY_CUT_RULE},phase:1,t:none,pass,nolog,'
        f'ctl:ruleRemoveById=190002,ctl:ruleRemoveById=190003"',
        *(
            f'SecRule {rule.condition} "id:{rule.id},phase:{rule.phase},t:none,{log},deny,'
            f"status:400,msg:'{rule.message}'\""
            for rule in crs.ENGINE_RULES
        ),
    )


WAF_PARSE = _waf_parse("log")
#
# The same refusals, not written to the engine's log. For virtual patching in
# `log` beside the rule set: both engines then see the request, and one that
# could not be read would be two findings for one request.
#
WAF_PARSE_QUIET = _waf_parse("nolog")


#
# An exception's own rules, numbered from here within each object's
# application (the base uses 2000xx and 1900xx; the rule set 9xxxxx). Each
# object has its own rule set, so the numbers repeat between objects without
# meeting.
#
WAF_EXCEPTION_FIRST_ID = 210000


def _waf_exception_directives(exceptions: Sequence[WafException]) -> tuple[list[str], list[str]]:
    """What the exceptions add before the rule set, and after it.

    An exception on paths is a phase 1 rule ahead of the rule set, which takes
    the rule (or the field from it) away for that request only; the path is
    compared exactly, after the same decoding and normalising the rule set
    applies. One on every path changes the rule itself, once, after the rule
    set has defined it. Both forms measured in a real HAProxy and engine
    (26-10-03), including that `/search/../admin` is not `/search`.
    """

    before: list[str] = []
    after: list[str] = []
    number = WAF_EXCEPTION_FIRST_ID
    for exception in exceptions:
        # The field is taken from the rule that reads it (`crs.COLLECTED`).
        reader = crs.collected_by(exception.rule)
        if exception.field:
            action = f"ctl:ruleRemoveTargetById={reader};{exception.field}"
        else:
            action = f"ctl:ruleRemoveById={exception.rule}"
        if not exception.paths:
            after.append(
                f'SecRuleUpdateTargetById {reader} "!{exception.field}"'
                if exception.field
                else f"SecRuleRemoveById {exception.rule}"
            )
            continue
        for path in exception.paths:
            before.append(
                f'SecRule REQUEST_FILENAME "{_waf_path_operator(path)}" "id:{number},phase:1,'
                f'pass,nolog,t:none,t:urlDecodeUni,t:normalisePath,{action}"'
            )
            number += 1
    return before, after


#
# A counter per exception (B273): what the exception let through, which the
# engine otherwise leaves no trace of - a target it does not inspect is not a
# match. The counter is the rule itself, narrowed to what the exception names,
# logging and scoring nothing. Its ID is six digits, which the engine, the
# collector and the tables all require, and unique within the object, which
# the engine requires (a repeated ID stops it starting - measured 26-10-11):
# (3 + slot) x 100000 + the rule's last five digits, the slot being the
# exception's own number on its rule less one (`waf_counter_numbers`). Six per
# rule and object are counted (`WAF_COUNTER_SLOTS`); 300000-899999 meets neither
# the rule set's 9xxxxx nor our 2xxxxx.
#
WAF_COUNTER_MESSAGE = "Allowed by exception"
#
# The rule files around the counters, together `*.conf` in its order: the
# initialisation (and an exclusion file before it, if one is ever installed)
# first, the rules after. A glob that matches nothing is a warning in the
# engine, not an error; `test_the_globs_take_every_rule_file_once_in_order`
# holds them to the installed rule set.
#
WAF_RULES_BEFORE_COUNTERS = ("REQUEST-90[01]-*.conf",)
WAF_RULES_AFTER_COUNTERS = ("REQUEST-90[2-9]-*.conf", "REQUEST-9[1-9]?-*.conf", "RESPONSE-*.conf")
#
# The actions a counter keeps from the rule's links: how the value is
# transformed and matched, and whether the chain goes on. Everything that
# blocks, scores, tags or names the rule goes; a variable a later link reads
# is kept (below).
#
_COUNTER_KEPT = ("t:", "multiMatch", "capture", "chain")
_FROM_FILE = re.compile(r"^(!?@(?:pmFromFile|pmf|ipMatchFromFile|ipMatchF)\s+)(.*)$")


def waf_counter_ids(exceptions: Sequence[WafException]) -> tuple[int | None, ...]:
    """Each exception's counter ID in the engine, None past the slots (B273)."""

    numbers = waf_counter_numbers((e.rule, e.counter) for e in exceptions)
    return tuple(
        None if number is None else (2 + number) * 100000 + exception.rule % 100000
        for exception, number in zip(exceptions, numbers, strict=True)
    )


def _counter_operator(operator: str) -> str:
    """The operator, with a list file named where the engine can find it.

    The rule set names its lists relative to the rule file; a counter is
    written in `coraza.yaml`, which has no rule file to be relative to.
    """

    found = _FROM_FILE.fullmatch(operator)
    if found is None:
        return operator
    files = [
        name if name.startswith("/") else f"{WAF_DIRECTORY}/crs/rules/{name}"
        for name in found.group(2).split()
    ]
    return found.group(1) + " ".join(files)


#
# What a counter's later links read of what an earlier link set (B601). The
# rule's own `setvar` writes a name the rule set reads too (931130's
# `rfi_parameter_*`, read by an unanchored `TX:/rfi_parameter_.*/` in its own
# second link), so a counter that set the same name would have its variable
# read by the rule's links in a request where the rule did not set it
# (measured 26-12-18: a request the rule lets through became a 403). A counter
# sets every variable a later link reads under a name of its own,
# `hc<counter>_v<n>` and, for a name the rule builds from a match, the same
# macro after it, and the later links are rewritten to read that. Nothing in
# the rule set reads an `hc` name in a request that has no stem in its names
# (`TheCounterVariablesAreTheCounters`).
#
# The corner (B602): the macro tail is the request's own text, so the name of
# a parameter or a header ends up in the variable's name, and a regex target
# the rule set leaves unanchored (922110 `MULTIPART_HEADERS_CONTENT_TYPES_*`,
# 921180 `paramcounter_.*`, 931130 `rfi_parameter_.*`) reads the variable of
# a request whose name holds the stem. That request can be refused by the
# rule that reads it while an exception for 931130 or 920450 is in force:
# only in the refusing direction, and only with names no client uses. The
# alternative, numbered names, gives 931130 no field to name, which is what
# the counter is for. The manual says so.
#
_SETVAR_NAME = re.compile(r"^(setvar:'?)tx\.([^=']+)(=.*)$", re.IGNORECASE | re.DOTALL)
_TX_TARGET = re.compile(
    r"(?P<lead>[&!]*)TX:(?:/(?P<regex>(?:\\.|[^/\\])*)/|(?P<name>[^|/][^|]*))", re.IGNORECASE
)
_TX_MACRO = re.compile(r"%\{tx\.([^}%]+)\}", re.IGNORECASE)


def _target_reads(target: re.Match[str], name: str) -> bool:
    """Whether a `TX:` target of a link reads the variable `name` (lower case, as the rule writes it)."""

    regex = target.group("regex")
    literal = "%{" not in name
    if regex is None:
        return literal and target.group("name").lower() == name
    try:
        pattern = re.compile(regex, re.IGNORECASE)
    except re.error:
        return True
    stem = name if literal else name.partition("%{")[0]
    return bool(pattern.search(stem) or (not literal and pattern.search(stem + "a")))


def _link_reads(link: crs.Link, name: str) -> bool:
    """Whether a link reads the variable `name` in its targets or, for a plain name, its operator."""

    if any(_target_reads(target, name) for target in _TX_TARGET.finditer(link.variables)):
        return True
    return "%{" not in name and any(
        found.group(1).lower() == name for found in _TX_MACRO.finditer(link.operator)
    )


def counter_variables(counter: int, links: Sequence[crs.Link]) -> dict[str, tuple[str, int, int]]:
    """The variables a counter sets in place of the rule's: name -> (counter's name, first link, number).

    The key is the rule's name in lower case. A name is here only if a later
    link reads it; a score is never kept.
    """

    first: dict[str, tuple[int, str]] = {}
    for index, link in enumerate(links):
        for action in link.actions:
            found = _SETVAR_NAME.fullmatch(action)
            if found is not None and "score" not in found.group(2).lower():
                first.setdefault(found.group(2).lower(), (index, found.group(2)))
    renamed: dict[str, tuple[str, int, int]] = {}
    for name, (index, written) in first.items():
        if any(_link_reads(link, name) for link in links[index + 1 :]):
            number = len(renamed)
            tail = written[written.index("%{") :] if "%{" in written else ""
            renamed[name] = (
                f"hc{counter}_v{number}" + (f"_{tail}" if tail else ""),
                index,
                number,
            )
    return renamed


def _counter_reads(
    link: crs.Link, index: int, counter: int, renamed: Mapping[str, tuple[str, int, int]]
) -> tuple[str, str]:
    """A link's variables and operator reading what the counter set, not what the rule did."""

    earlier = {name: item for name, item in renamed.items() if item[1] < index}
    variables = link.variables
    for target in reversed(list(_TX_TARGET.finditer(link.variables))):
        read = [item for name, item in earlier.items() if _target_reads(target, name)]
        if not read:
            continue
        if target.group("regex") is None:
            replacement = f"{target.group('lead')}TX:{read[0][0]}"
        else:
            numbers = "|".join(str(item[2]) for item in read)
            replacement = f"{target.group('lead')}TX:/^hc{counter}_v(?:{numbers})(?:_|$)/"
        variables = variables[: target.start()] + replacement + variables[target.end() :]
    operator = _TX_MACRO.sub(
        lambda found: (
            f"%{{tx.{earlier[found.group(1).lower()][0]}}}"
            if found.group(1).lower() in earlier
            else found.group(0)
        ),
        link.operator,
    )
    return variables, operator


def _counter_actions(link: crs.Link, renamed: Mapping[str, tuple[str, int, int]]) -> list[str]:
    """What one of the rule's links keeps in a counter."""

    kept = []
    for action in link.actions:
        variable = _SETVAR_NAME.fullmatch(action)
        if variable is not None:
            item = renamed.get(variable.group(2).lower())
            if item is not None:
                kept.append(f"{variable.group(1)}tx.{item[0]}{variable.group(3)}")
            continue
        if action.startswith(_COUNTER_KEPT) and action != "chain":
            kept.append(action)
    return kept


#
# What a counter logs, and the part of the log text the collector reads as the
# field (B601, B602, P3-2): the name twice, then the value, with no blank in
# it (`SecRuleUpdateActionById` hands the engine its argument split at blanks,
# so a blank in the text stops the engine, measured 26-12-18; a `:` goes
# through). The collector takes the field only when what follows the name is
# the same name and `=`, so a name that holds an `=` (`a%3Db`, a JSON key) is
# not read as the shorter name before it.
#
WAF_NAMED_TEXT = "%{MATCHED_VAR_NAME}=%{MATCHED_VAR_NAME}=%{MATCHED_VAR}"
WAF_NAMED_LOGDATA = f"logdata:'{WAF_NAMED_TEXT}'"
_WAF_MATCHED = ("MATCHED_VARS", "MATCHED_VAR")


def _names_the_member(
    links: Sequence[crs.Link], renamed: Mapping[str, tuple[str, int, int]], *, named_by: str = ""
) -> bool:
    """Whether the last link of a chain is read in what the first link matched, so its match names the member.

    A link over `MATCHED_VARS` or `MATCHED_VAR` holds what the earlier links
    matched, and one over a variable the rule names after a match
    (931130's `rfi_parameter_%{MATCHED_VAR_NAME}`, 920450's
    `header_name_920450_%{tx.0}`) holds one entry for each. In either, the
    name of the last link's match is the member (B602). A last link over
    anything else (`TX:1`, a capture of the first link's last match) is
    decided by the first link's last match, whose name is what the first
    link's own `setvar` keeps. With `named_by` only a variable named after
    that macro is meant, as the collector can read it as a field.
    """

    last = links[-1]
    for found in _WAF_TARGET_NAME.finditer(last.variables):
        if found.group(2) is None and found.group(1).upper() in _WAF_MATCHED:
            return True
    return any(
        "%{" in name and named_by.lower() in name and _link_reads(last, name) for name in renamed
    )


def _waf_counter(exception: WafException, counter: int, definition: crs.Definition) -> list[str]:
    """One exception's counter: guards, then the rule's links, as one chain.

    A rule of one link has the guards first. A chain has them last: a link
    over `MATCHED_VARS` reads every variable matched so far in the chain, the
    guards' too (`/whole`, measured 26-12-18 as a counter that counted a
    request the rule lets through and named `REQUEST_FILENAME` as the field), so
    a guard goes after the rule's last link and the rule's last link keeps what
    the log text needs, as the guards would overwrite it.
    """

    guards: list[tuple[str, str, list[str]]] = []
    #
    # The level the rule runs at, not the one it blocks at: an object that
    # observes a higher level runs that level's rules, and an exception there
    # lets a match through that the counter has to see (B557, measured
    # 26-12-06: guarded on the blocking level it counted nothing). CRS sets
    # the detection level to the blocking level where the object observes
    # none, so the guard is the same as before there.
    #
    if definition.paranoia > 1:
        guards.append(("TX:DETECTION_PARANOIA_LEVEL", f"@ge {definition.paranoia}", ["t:none"]))
    if exception.paths:
        alternatives = "|".join(_waf_path_pattern(path) for path in exception.paths)
        guards.append(
            (
                "REQUEST_FILENAME",
                f"@rx ^(?:{alternatives})$",
                ["t:none", "t:urlDecodeUni", "t:normalisePath"],
            )
        )
    renamed = counter_variables(counter, definition.links)
    chained = len(definition.links) > 1
    target, data = f"hc{counter}_target", f"hc{counter}_data"
    last_names = chained and _names_the_member(definition.links, renamed)
    links: list[tuple[str, str, list[str]]] = []
    for index, link in enumerate(definition.links):
        variables, operator = _counter_reads(link, index, counter, renamed)
        #
        # The field narrows the rule's first link, as the exception's own
        # `ctl:ruleRemoveTargetById` takes it from the first link only. The key
        # in lower case: the engine takes a key of the exception without regard
        # to case but a variable's selector of `ARGS_NAMES` only as it stores it
        # (measured 26-12-18, B602: `ARGS_NAMES:Base64_Decode` selected nothing).
        #
        if index == 0 and exception.field:
            collection, separator, key = exception.field.partition(":")
            variables = f"{collection}{separator}{key.lower()}"
        actions = _counter_actions(link, renamed)
        if chained:
            #
            # Where the chain hit, kept in variables of the counter's own:
            # the last link's name where that is the member, else the first
            # link's (it is the one the chain was decided on).
            #
            if index == 0 and not last_names:
                actions.append(f"setvar:'tx.{target}=%{{MATCHED_VAR_NAME}}'")
            if index == len(definition.links) - 1:
                if last_names:
                    actions.append(f"setvar:'tx.{target}=%{{MATCHED_VAR_NAME}}'")
                actions.append(f"setvar:'tx.{data}=%{{MATCHED_VAR}}'")
        links.append((variables, _counter_operator(operator), actions))
    #
    # The whole chain's text. A chain's last match is its last link's, which a
    # guard link after the rule's would be, so the chain's own variables carry
    # the field and the value.
    #
    text = f"%{{tx.{target}}}=%{{tx.{target}}}=%{{tx.{data}}}" if chained else WAF_NAMED_TEXT
    first = [
        f"id:{counter}",
        f"phase:{definition.phase}",
        "pass",
        "log",
        f"tag:'paranoia-level/{definition.paranoia}'",
        f"msg:'{WAF_COUNTER_MESSAGE} {exception.rule}'",
        f"logdata:'{text}'",
    ]
    chain = [*links, *guards] if chained else [*guards, *links]
    lines = []
    for index, (variables, operator, actions) in enumerate(chain):
        more = ["chain"] if index < len(chain) - 1 else []
        written = ",".join([*(first if index == 0 else []), *actions, *more])
        indent = "" if index == 0 else "  "
        lines.append(f'{indent}SecRule {variables} "{operator}" "{written}"')
    return lines


#
# A rule whose log text does not say which member of a collection made it hit
# leaves the WAF page nothing to narrow an exception by: it can offer the
# whole rule or a path, and 920230 was turned off whole in a real object
# (B601, 26-12-18). Such a rule is given the log text of `WAF_NAMED_TEXT`
# after the rule set has defined it. Two kinds are on the list, read from the
# rule set's own definitions, so a rule it adds or changes is judged as these
# are:
#
# - a rule over a collection an exception can name (`WAF_KEYED_FIELDS`) whose
#   text names no member (920230 over ARGS), and, for a chain, whose last link
#   reads that collection or what it matched; a chain that reads something
#   else (920450 over the header names, which no exception names) gets none;
# - a chain that names the member through a variable its first link set
#   (931130's `tx.original_target`, 932200's `TX.932200_MATCHED_VAR_NAME`),
#   which is the first link's last match and not the member the later links
#   accepted (B602), and whose last link is read in the member.
#
_WAF_COLLECTIONS = frozenset(WAF_KEYED_FIELDS)
_WAF_TARGET_NAME = re.compile(r"(?<![A-Za-z0-9_:/!&])([A-Za-z_]+)(:(?:/(?:\\.|[^/\\])*/|[^|]*))?")


def waf_unnamed_rules(definitions: Mapping[int, crs.Definition]) -> tuple[int, ...]:
    """The rules whose log text does not name the member of a collection that made them hit."""

    unnamed = []
    for rule, definition in sorted(definitions.items()):
        links = definition.links
        if not any(
            found.group(2) is None and found.group(1).upper() in _WAF_COLLECTIONS
            for found in _WAF_TARGET_NAME.finditer(links[0].variables)
        ):
            continue
        logged = " ".join(a for a in links[0].actions if a.lower().startswith("logdata")).lower()
        through_variable = "found within %{tx." in logged
        names = "matched_var_name" in logged or "found within" in logged
        if len(links) == 1:
            if not names:
                unnamed.append(rule)
            continue
        member = _names_the_member(
            links, counter_variables(0, links), named_by="%{matched_var_name}"
        )
        if through_variable:
            if member:
                unnamed.append(rule)
        elif not names and (
            member
            or any(
                found.group(2) is None and found.group(1).upper() in _WAF_COLLECTIONS
                for found in _WAF_TARGET_NAME.finditer(links[-1].variables)
            )
        ):
            unnamed.append(rule)
    return tuple(unnamed)


def _waf_counter_directives(
    exceptions: Sequence[WafException], definitions: Mapping[int, crs.Definition]
) -> list[str]:
    """Every exception's counter; none for a rule the rule set does not define."""

    lines: list[str] = []
    for exception, counter in zip(exceptions, waf_counter_ids(exceptions), strict=True):
        definition = definitions.get(exception.rule)
        if counter is not None and definition is not None:
            lines.extend(_waf_counter(exception, counter, definition))
    return lines


def _regex_literal(path: str) -> str:
    """A route path as a regular expression that matches it and nothing else.

    Each character of the path's alphabet (`proxy_model.ROUTE_PATH`) that a
    pattern reads as an operator stands in a class of its own rather than
    behind a backslash, which a directive's quoting would have to carry too.
    """

    return "".join(f"[{c}]" if c in ".$()*+" else c for c in path)


def _waf_path_pattern(path: str) -> str:
    """One exception path as a regular expression of the engine's normalised path.

    The root is `//?`, as `_waf_path_operator` says. A segment that is `*`
    is any one segment (`proxy_model.waf_path_covers`).
    """

    if path == "/":
        return "//?"
    return "/".join(
        "[^/]+" if segment == WAF_PATH_ANY else _regex_literal(segment)
        for segment in path.split("/")
    )


def _waf_path_operator(path: str) -> str:
    """The comparison an exception's path makes, after the engine's normalising.

    Exact for every path but the root. Coraza 3.7 normalises `/` to `//` (it
    cleans the path and then puts the trailing slash back), so `@streq /` never
    matched and an exception on the root let nothing through - measured
    26-10-11 against the engine the nodes run. Only the root becomes `//`, so
    both spellings are accepted for it: the exception still holds the day the
    engine stops doing that, and still covers no other path. A path with a `*`
    segment is the pattern `_waf_path_pattern` makes, whole (26-12-08).
    """

    if path == "/":
        return "@rx ^//?$"
    if WAF_PATH_ANY in path.split("/"):
        return f"@rx ^{_waf_path_pattern(path)}$"
    return f"@streq {path}"


#
# A body no parser claims, read whole into REQUEST_BODY on an object that runs
# an application's plugin (B573). The rule set asks the engine to fill that
# variable for such a body (901340); Coraza then parses it as form fields
# (corazawaf/coraza#1628), where ModSecurity, which the plugins are written
# for, leaves it whole - and a plugin's exclusions for REQUEST_BODY miss.
# Measured 26-12-10: Nextcloud's tests 364/375 without, 373/375 with; the rule
# set's own 4987 the same either way. After the XML and JSON choices above it,
# and before the plugin, whose own choice of a parser then stands.
#
WAF_RAW_BODY = (
    'SecRule REQBODY_PROCESSOR "!@rx (?:URLENCODED|MULTIPART|XML|JSON)" '
    '"id:200010,phase:1,t:none,pass,nolog,ctl:requestBodyProcessor=RAW"'
)


def _waf_files(
    guarded: Sequence[Proxy],
    definitions: Mapping[int, crs.Definition],
    plugins: Mapping[str, crs.Plugin],
    trusted: bool,
) -> dict[str, str]:
    """`coraza.yaml` - one application per object - and the SPOE configuration."""

    if not guarded:
        return {}
    crs = f"{WAF_DIRECTORY}/crs"
    named = waf_unnamed_rules(definitions)
    applications = []
    for proxy in guarded:
        assert proxy.waf is not None  # noqa: S101 - `guarded` holds only these
        before, after = _waf_exception_directives(proxy.waf.exceptions)
        plugin_ahead: list[str] = []
        plugin_after: list[str] = []
        if proxy.waf.application is not None:
            plugin = plugins.get(proxy.waf.application)
            if plugin is None:
                raise GeneratorError(
                    f"{proxy.name}: the rule set on the manager has no exceptions for "
                    f"{WAF_APPLICATIONS[proxy.waf.application]}; install the current "
                    "haprion-crs package"
                )
            #
            # Where the rule set's own documentation puts a plugin: its
            # configuration and its before-rules after the setup and before
            # the rules, its after-rules after them.
            #
            plugin_ahead = [WAF_RAW_BODY, *(f"Include {crs}/{path}" for path in plugin.ahead)]
            plugin_after = [f"Include {crs}/{path}" for path in plugin.after]
        directives = [
            *WAF_BASE,
            *WAF_PARSE,
            *before,
            f"Include {crs}/crs-setup.conf",
            #
            # CRS reads the level from this variable if set before its
            # initialisation; its own setup file leaves id 900000 to us.
            #
            f'SecAction "id:900000,phase:1,pass,t:none,nolog,'
            f"setvar:tx.blocking_paranoia_level={proxy.waf.paranoia}"
            + (
                f",setvar:tx.detection_paranoia_level={proxy.waf.observe}"
                if proxy.waf.observe is not None
                else ""
            )
            + '"',
            #
            # The rule set's LTS line ships its fix for attacks in XML
            # attribute values (GHSA-6jp8-c2w2-x7wr) off; without this an
            # attack there passes at every level (B338). The id is the one its
            # setup template gives the switch.
            #
            'SecAction "id:900510,phase:1,pass,t:none,nolog,setvar:tx.crs_xml_attr_inspect=1"',
            *plugin_ahead,
            #
            # The counters after the rule set's initialisation and before its
            # rules: a counter reads what 901 sets (911100 compares the method
            # to `tx.allowed_methods`, empty before it, so every request was
            # counted - 2026-10-31), and one in phase 2 runs before the score
            # is judged, so it counts a request refused for other rules.
            #
            *(f"Include {crs}/rules/{pattern}" for pattern in WAF_RULES_BEFORE_COUNTERS),
            *_waf_counter_directives(proxy.waf.exceptions, definitions),
            *(f"Include {crs}/rules/{pattern}" for pattern in WAF_RULES_AFTER_COUNTERS),
            *plugin_after,
            *(f'SecRuleUpdateActionById {rule} "{WAF_NAMED_LOGDATA}"' for rule in named),
            *after,
        ]
        applications.append(_waf_application(proxy.name, directives))
    applications.append(_waf_application(WAF_UNKNOWN_APPLICATION, ["SecRuleEngine Off"]))
    return {
        "coraza.yaml": _engine_file(WAF_ENGINE_PORT, applications),
        "spoe.conf": _spoe_file(
            WAF_SPOE_ENGINE, WAF_SPOE_GROUP, WAF_BACKEND, trusted, " exportRuleIDs=bool(true)"
        ),
    }


def _vpatch_files(patched: Sequence[Proxy], trusted: bool) -> dict[str, str]:
    """`vpatch.yaml` and its SPOE configuration: virtual patching, one application per object.

    The base settings and the refusals of what could not be read are the rule
    set's (WAF_BASE, WAF_PARSE): a request made unreadable would otherwise
    carry an attack past these rules as it would past those. The exceptions
    come before the rules, since each is a rule that takes the patch away for
    the requests it covers. By the tag and not by the number, which changes
    with the rule; the whole chain goes, and the tag is compared whole
    (measured 26-12-22: letting `vpatch-A-1` through leaves `vpatch-A-10`).
    """

    if not patched:
        return {}
    applications = []
    for proxy in patched:
        assert proxy.waf is not None  # noqa: S101 - `patched` holds only these
        applications.append(
            _waf_application(
                proxy.name,
                [
                    *WAF_BASE,
                    *(
                        WAF_PARSE_QUIET
                        if proxy.waf.inspecting and proxy.waf.virtual_patching == "log"
                        else WAF_PARSE
                    ),
                    *_patch_exception_directives(proxy.waf.patch_exceptions),
                    f"Include {VPATCH_RULES}/*.conf",
                ],
            )
        )
    applications.append(_waf_application(WAF_UNKNOWN_APPLICATION, ["SecRuleEngine Off"]))
    return {
        "vpatch.yaml": _engine_file(VPATCH_ENGINE_PORT, applications),
        "vpatch-spoe.conf": _spoe_file(
            VPATCH_SPOE_ENGINE, VPATCH_SPOE_GROUP, VPATCH_BACKEND, trusted
        ),
    }


def _patch_exception_directives(exceptions: Sequence[PatchException]) -> list[str]:
    lines: list[str] = []
    for exception in exceptions:
        action = f"ctl:ruleRemoveByTag={VPATCH_TAG}{exception.patch}"
        if not exception.paths:
            number = WAF_EXCEPTION_FIRST_ID + len(lines)
            lines.append(f'SecAction "id:{number},phase:1,pass,nolog,t:none,{action}"')
        for path in exception.paths:
            number = WAF_EXCEPTION_FIRST_ID + len(lines)
            lines.append(
                f'SecRule REQUEST_FILENAME "{_waf_path_operator(path)}" "id:{number},phase:1,'
                f'pass,nolog,t:none,t:urlDecodeUni,t:normalisePath,{action}"'
            )
    return lines


def _engine_file(port: int, applications: Sequence[str]) -> str:
    """One engine's own configuration, for its applications."""

    lines = [
        *HEADER,
        f"bind: 127.0.0.1:{port}",
        "log_level: info",
        "log_file: /dev/stdout",
        "log_format: json",
        f"default_application: {WAF_UNKNOWN_APPLICATION}",
        "applications:",
        *applications,
    ]
    return "\n".join(lines) + "\n"


def _spoe_file(engine: str, group: str, backend: str, trusted: bool, more: str = "") -> str:
    """What HAProxy sends one engine, and the prefix its answer's variables get.

    `src-ip` is the visitor: the engine writes it on every rule it matches, and
    a finding counts its clients by it. With a trusted proxy the connection's
    address would make every visitor behind it one client.
    """

    source = VISITOR if trusted else "src"

    return _lines(
        HEADER,
        [
            "",
            f"[{engine}]",
            f"spoe-agent {engine}-agent",
            f"    groups {group}",
            f"    option var-prefix {engine}",
            "    option set-on-error error",
            "    timeout processing 500ms",
            f"    use-backend {backend}",
            "",
            f"spoe-message {SPOE_MESSAGE}",
            f"    args app=var(txn.{engine}.app) id=var(txn.{engine}.request) src-ip={source} "
            "src-port=src_port dst-ip=dst dst-port=dst_port method=method path=path query=query version=req.ver "
            f"headers=req.hdrs body=req.body{more}",
            "",
            f"spoe-group {group}",
            f"    messages {SPOE_MESSAGE}",
        ],
    )


def _waf_application(name: str, directives: Sequence[str]) -> str:
    """One application in `coraza.yaml`. The directives are a literal block:
    nothing in them is YAML, and what in them comes from a person - numbers,
    and an exception's field and paths - the model has already held to its
    ranges and characters.

    `info`, not `warn`: the engine logs a match at its rule's severity, so at
    `warn` the rule set's NOTICE rules scored without ever being logged, and
    never became a finding (measured 26-10-11: an empty Accept header was on
    the record and not in the log). Ordinary requests log nothing at either
    level - measured on a hundred."""

    return "\n".join(
        [
            f"  - name: {name}",
            "    directives: |",
            *(f"      {line}" for line in directives),
            "    response_check: false",
            "    transaction_ttl_ms: 60000",
            "    log_level: info",
            "    log_file: /dev/stdout",
            "    log_format: json",
        ]
    )


def _global_lines(*, serves_tls: bool, structured: bool, chroot: bool) -> list[str]:
    """The generated `global` section, or nothing (B576).

    The Diffie-Hellman parameters where something listens with TLS (B571), and
    what HAProxy keeps of a ClientHello where the structured record of a
    failed handshake is written (B575). First in the first file that sorts
    before the frontends: HAProxy reads the parameters as it reads each bind
    line, so a `global` after them leaves DHE unoffered (measured 26-12-10).
    The file is reached from `conf.d` by a relative path, as the certificate
    lists are (`default-path config`, which the core is held to).

    And the chroot HAProxy finds the traffic log's socket from, where the
    stream is logged and nothing handwritten names one (26-12-24): HAProxy 3.5
    without the line runs in an empty directory of its own and drops every
    record. A line in `core/` or `manual/` is the operator's and stands alone,
    since HAProxy keeps the first and warns of the next; one that names another
    directory is refused by `traffic_stream.problem`.
    """

    lines = [f"    chroot {HAPROXY_CHROOT}"] if chroot else []
    if serves_tls:
        lines.append(f"    ssl-dh-param-file ../{TLS_TARGET}/{tls_policy.DH_PARAMS_FILE}")
        if structured:
            lines.append(f"    tune.ssl.capture-buffer-size {tls_policy.CAPTURE_BUFFER_SIZE}")
    return ["", "global", *lines] if lines else []


def _cluster_file(
    settings: ClusterSettings,
    peers: Sequence[str] = (),
    nodes: Sequence[tuple[str, str]] = (),
    globals_: Sequence[str] = (),
) -> str:
    """The generated `global`, the metrics exporter and the peers section.

    The external log receivers are not here: rsyslog on the node sends to them
    with a queue on disk (B286), written beside this as `rsyslog/forward.conf`.
    """

    body: list[str] = [*globals_]
    if settings.metrics is not None:
        body.extend(_metrics_frontend(settings.metrics, nodes))
    body.extend(peers)
    return _lines(HEADER, body)


def _peers_section(
    settings: ClusterSettings,
    nodes: Sequence[tuple[str, str]],
    reservations: Reservations,
) -> list[str]:
    """The section the nodes share their stick tables in, or nothing (B270).

    One `peer` line per node with the address the caller looked up, and the
    same file on every node: HAProxy finds its own line by its host name, so a
    node's name has to be its host name. The other form - `bind` and `server`
    lines - cannot be one file for all nodes, because the local node's line may
    carry no address there (measured on 3.4.6).
    """

    if settings.peers is None:
        return []
    port = settings.peers.port
    if port in reservations.tcp_ports:
        raise GeneratorError(
            f"peers port {port} is reserved in manual/reservations.yaml for every address"
        )
    lines = ["", f"peers {PEERS_SECTION}"]
    for name, address in nodes:
        lines.append(f"    peer {name} {_bracketed(address)}:{port}")
    return lines


def _bracketed(address: str) -> str:
    return f"[{address}]" if ":" in address else address


def _metrics_frontend(metrics: Metrics, nodes: Sequence[tuple[str, str]]) -> list[str]:
    """HAProxy's own Prometheus exporter, for the sources the cluster names.

    Bound on each node's own address, never on a VIP: a VIP holds only its
    objects' ports (26-10-15), and a scrape of each node is what shows the
    passive one too. Both nodes read the same file, so it names every node's
    address; the other node's is not on the host, and `ip_nonlocal_bind`, which
    the VIP needs anyway, lets it be bound without ever being reached. The
    source list and the nodes' firewall are what keep it private. Only failures are
    logged; a scrape every few seconds is not traffic anybody reads.
    """

    return [
        "",
        f"frontend {METRICS_FRONTEND}",
        f"    guid {frontend_guid(METRICS_IDENTITY)}",
        f"    bind {','.join(f'{_bracketed(address)}:{metrics.port}' for _name, address in nodes)}"
        f" guid-prefix {listener_guid_prefix(METRICS_IDENTITY)}",
        "    mode http",
        "    option dontlog-normal",
        #
        # A cluster made before 1.0.1 carries `option httplog` in its defaults
        # and may have no log address, and HAProxy warns on every load about a
        # format with nowhere to go. `no log` does not silence it (measured on 3.4.7); an address
        # does. The process's own output is where a failed scrape is read, as
        # `dontlog-normal` leaves nothing else to log.
        #
        "    log stdout format raw local0",
        f"    timeout client {TIMEOUT_CLIENT}",
        "    http-request deny deny_status 403 unless { src " + " ".join(metrics.sources) + " }",
        "    http-request use-service prometheus-exporter if { path /metrics }",
        "    http-request return status 404",
    ]


def _refuse_metrics_port(metrics: Metrics, reservations: Reservations) -> None:
    """The exporter's port, which it takes on the nodes' own addresses.

    No object can meet it there - objects sit on VIPs - but a reservation can:
    one without an address holds the port on every address, the nodes' own
    included, and one with an address may name a node's. Either is refused, as
    the handwritten half that made it would bind the same port.
    """

    port = metrics.port
    if port in reservations.tcp_ports or any(
        reserved == port for _address, reserved in reservations.tcp_listeners
    ):
        raise GeneratorError(
            f"the metrics port {port} is reserved in manual/reservations.yaml for handwritten "
            "configuration"
        )


def source_of(proxy: Proxy, vip: Vip, sources: Mapping[str, str]) -> str | None:
    """The address this object connects to backends from.

    Public because the objects listing reports it (B222): a reader that worked
    the address out for itself would be a second copy of this rule.

    The VIP's own source unless the object names another. An object that names
    one the cluster does not define is refused rather than quietly falling back
    to the default: leaving from an unexpected address is exactly what a
    firewall rule further in will notice, at the worst possible moment.
    """

    if proxy.listen.source is None:
        return vip.source
    try:
        return sources[proxy.listen.source]
    except KeyError:
        known = ", ".join(sorted(sources)) or "none"
        raise GeneratorError(
            f"{proxy.name} leaves from the source address {proxy.listen.source}, which this "
            f"cluster does not define. Known source addresses: {known}"
        ) from None


def vip_of(proxy: Proxy, vips: Mapping[str, Vip], default_vip: str) -> Vip:
    """Which of the cluster's addresses this object sits on.

    An object that names an address the cluster does not have is refused here
    rather than defaulted onto some other address. Publishing a site onto the
    wrong VIP is not a smaller failure than not publishing it - it is a site
    reachable from a network that was never meant to reach it.
    """

    name = proxy.listen.vip or default_vip
    try:
        return vips[name]
    except KeyError:
        known = ", ".join(sorted(vips))
        raise GeneratorError(
            f"{proxy.name} sits on the VIP {name}, which this cluster does not have. "
            f"Known VIPs: {known}"
        ) from None


def _refuse_reserved(
    placed: Sequence[tuple[Vip, Proxy]], reservations: Reservations, ports: Mapping[str, int]
) -> None:
    """What the handwritten half of the configuration has already claimed.

    Refused here rather than left to the node, because both failures are ones
    HAProxy does not report as failures. A duplicated hostname is answered by
    whichever frontend happens to come first in the directory, and two
    frontends on one port both bind it under SO_REUSEPORT and then split the
    traffic at random - so the publish says it worked and the node answers
    correctly for roughly half the connections.

    Ports are asked per address. A cluster with several VIPs is the whole point
    of the file - something handwritten beside the generated objects - and a
    port claimed cluster-wide would block every managed object on every other
    address as well, which makes the reservation unusable exactly where it is
    needed. An entry written without an address still claims every one of them,
    because a `bind` line without an address does.
    """

    for _vip, proxy in placed:
        #
        # A subdomain claims every reserved name under it too (B278).
        #
        taken = sorted(
            name
            for name in reservations.hostnames
            if name in proxy.hostnames
            or any(wildcard_matches(pattern, name) for pattern in proxy.hostnames)
        )
        if taken:
            raise GeneratorError(
                f"{proxy.name} claims a hostname reserved in manual/reservations.yaml: "
                f"{', '.join(taken)}"
            )

    if not reservations.tcp_ports and not reservations.tcp_listeners:
        return
    #
    # Only the listeners objects actually cause to be bound. Reserving an
    # address and port nothing generated listens on is a person writing down
    # what the handwritten side uses, which is the file's whole purpose.
    #
    #
    # Not a syslog object's: a reservation is a TCP port (`tcp_ports`), and
    # IPVS takes the address and port on UDP alone.
    #
    for vip, proxy in placed:
        port = proxy.listen.port
        if (
            port is not None
            and proxy.listen.protocol != "syslog"
            and reservations.claims(vip.address, port)
        ):
            raise GeneratorError(
                f"{proxy.name} listens on {vip.name} port {port}, which "
                f"manual/reservations.yaml reserves for handwritten configuration"
            )

    wanted = {
        (vip.name, vip.address, protocol)
        for protocol in ports
        for vip, proxy in placed
        if _serves_shared(proxy, protocol)
    }
    for name, address, protocol in sorted(wanted):
        port = ports.get(protocol)
        if port is not None and reservations.claims(address, port):
            raise GeneratorError(
                f"this cluster serves {protocol} on {name} port {port}, which "
                f"manual/reservations.yaml reserves for handwritten configuration"
            )


def _refuse_unknown_certificates(proxies: Sequence[Proxy], certificates: Sequence[str]) -> None:
    """A certificate an object may choose is one the cluster distributes.

    The model cannot ask this question - it reads one object and knows nothing
    about the cluster - so it is asked here, against the allowlist the cluster
    configuration carries. A name that is merely plausible would reach the node
    as a path to a file that is not there, and HAProxy refuses to start on a
    missing certificate rather than serving the site without TLS.
    """

    allowed = set(certificates)
    for proxy in proxies:
        wanted = proxy.listen.certificate
        if wanted is not None and wanted not in allowed:
            known = ", ".join(sorted(allowed)) or "none"
            raise GeneratorError(
                f"{proxy.name} asks for the certificate {wanted}, which this cluster does not "
                f"distribute. Available: {known}"
            )


def refuse_unknown_authorities(proxies: Sequence[Proxy], authorities: Sequence[str]) -> None:
    """A CA a pool verifies against is one the cluster's nodes carry (B276).

    The same question `_refuse_unknown_certificates` asks of a listener, for
    the same reason: HAProxy refuses to start on a `ca-file` that is not
    there, and a name the registry does not send to this cluster is exactly
    that file.
    """

    allowed = set(authorities)
    known = ", ".join(sorted(allowed)) or "none"
    for proxy in proxies:
        for use in certificate_uses(proxy):
            if use.kind == "authority" and use.certificate not in allowed:
                where = f"pool {use.pool}" if use.pool else "its advanced config"
                raise GeneratorError(
                    f"{proxy.name} verifies its servers against the CA {use.certificate} in "
                    f"{where}, which this cluster does not carry. Add the CA to the cluster "
                    f"under Certificates. "
                    f"Carried: {known}"
                )
        #
        # A `ca-file` in advanced config names the file the node keeps,
        # `<ID>.pem`; any other name there is a file the node never has
        # (B552: it was not looked at, and HAProxy refused it on the node).
        #
        for file_name in advanced_authority_files(proxy):
            problem = advanced_config.authority_file_problem(file_name)
            if problem:
                raise GeneratorError(
                    f"{proxy.name}'s advanced config verifies servers against {problem}. "
                    f"Carried: {known}"
                )


def covers(san: str, hostname: str) -> bool:
    """Whether one name in a certificate answers for one hostname.

    A wildcard stands for exactly one label - `*.example.com` answers for
    `shop.example.com` and not for `a.b.example.com`, and not for
    `example.com` itself. That rule is the whole reason this function exists:
    it is the part people get wrong, it looks right until a browser refuses,
    and HAProxy serves the certificate either way without a word.

    Compared lowercased. Hostnames have already been held to `HOSTNAME` by the
    model, and a certificate's own names are matched case-insensitively by
    every client that reads them.
    """

    san = san.lower()
    hostname = hostname.lower()
    if not san.startswith("*."):
        return san == hostname
    suffix = san[1:]
    if not hostname.endswith(suffix):
        return False
    label = hostname[: -len(suffix)]
    return bool(label) and "." not in label


def _refuse_uncovered_hostnames(
    proxies: Sequence[Proxy], certificate_sans: Mapping[str, Sequence[str]]
) -> None:
    """A name served under a certificate that does not answer for it.

    HAProxy does not refuse this and cannot: a certificate is a file it loads,
    not a claim it checks against the objects using it. The client is what
    refuses, which makes the site look broken to visitors while every layer
    here reports success.

    Only checked where the caller supplied coverage data. A cluster whose
    installation has no certificate root configured cannot answer the question
    at all, and refusing every https object there would be worse than not
    asking - see `docs/user-manual.md`.

    A certificate the caller has no entry for is not treated as covering
    nothing. `_refuse_unknown_certificates` has already held every name to the
    cluster's own list, so an absence here means the file could not be read,
    and inventing a refusal from a failed read would block a publish for a
    reason that has nothing to do with the object.
    """

    for proxy in proxies:
        wanted = proxy.listen.certificate
        if wanted is None:
            continue
        sans = certificate_sans.get(wanted)
        if sans is None:
            continue
        uncovered = [
            hostname
            for hostname in proxy.hostnames
            if not any(covers(san, hostname) for san in sans)
        ]
        if uncovered:
            known = ", ".join(sorted(sans)) or "nothing"
            raise GeneratorError(
                f"{proxy.name} serves {', '.join(uncovered)} under the certificate {wanted}, "
                f"which does not answer for {'that name' if len(uncovered) == 1 else 'those names'}. "
                f"{wanted} covers: {known}. To do this deliberately, publish again with the "
                f"certificate mismatch override."
            )


def _vip_tls_terms(vips: Mapping[str, Vip], profiles: Mapping[str, TlsProfile]) -> dict[str, str]:
    """What each VIP's TLS choice is on its bind lines; "" where it names none.

    Every VIP, not only those with an https object: a name the cluster does not
    have is a broken reference whether or not anything is served on it yet, and
    the network parser cannot ask, since the profiles are in another file (B579).
    """

    terms: dict[str, str] = {}
    for name, vip in sorted(vips.items()):
        if vip.tls_policy is None:
            terms[name] = ""
            continue
        profile = profile_named(vip.tls_policy, profiles)
        if profile is None:
            raise GeneratorError(
                f"the VIP {name} names the TLS profile {vip.tls_policy}, which this cluster does "
                "not have. Add it under Settings, TLS profiles, or choose another for the VIP on "
                "the Network page"
            )
        if vip.http3 and not profile.speaks_tls13:
            raise GeneratorError(
                f"the VIP {name}: HTTP/3 needs TLS 1.3, and its TLS profile {vip.tls_policy} "
                "is TLS 1.2 only"
            )
        terms[name] = profile_terms(profile)
    return terms


def _refuse_unservable_keys(
    placed: Sequence[tuple[Vip, Proxy]],
    profiles: Mapping[str, TlsProfile],
    certificate_keys: Mapping[str, str],
) -> None:
    """A certificate the VIP's TLS profile has no TLS 1.2 cipher for (26-12-10).

    `haproxy -c` accepts it and the client is what refuses: an RSA certificate
    under a profile with only ECDHE-ECDSA ciphers answers no TLS 1.2 client at
    all. Asked for what the bind line's terms apply to, as `_crt_list` writes
    it: the certificate of every object that names no TLS of its own, and the
    list's first line, which names none either. An object with its own TLS
    names a built-in policy, and those offer both kinds.

    A certificate the caller has no key for is not checked, as
    `_refuse_uncovered_hostnames` does not check what it could not read.
    """

    served: dict[str, tuple[Vip, set[str], list[str]]] = {}
    for vip, proxy in placed:
        certificate = proxy.listen.certificate
        if proxy.listen.protocol != "https" or certificate is None or vip.tls_policy is None:
            continue
        _vip, plain, every = served.setdefault(vip.name, (vip, set(), []))
        every.append(certificate)
        if proxy.listen.tls_policy is None:
            plain.add(certificate)
    for name, (vip, plain, every) in sorted(served.items()):
        profile = profile_named(vip.tls_policy or "", profiles)
        if profile is None:
            continue
        for certificate in sorted(plain | {sorted(every)[0]}):
            key = certificate_keys.get(certificate)
            if key is not None and not serves_key(profile, key):
                raise GeneratorError(
                    f"the VIP {name} serves the certificate {certificate}, which has an "
                    f"{key.upper()} key, and its TLS profile {profile.name} has no TLS 1.2 cipher "
                    f"for that key: every TLS 1.2 client would be refused. Tick an "
                    f"{'ECDHE-RSA or DHE-RSA' if key == 'rsa' else 'ECDHE-ECDSA'} cipher in the "
                    f"profile, or use a certificate with {'an ECDSA' if key == 'rsa' else 'an RSA'} key"
                )


def _sources_but_denied(proxy: Proxy) -> tuple[str, ...]:
    """Every source an object names anywhere but in *Denied*, where alone a blocklist may stand."""

    return (
        *proxy.allow_from,
        *(source for rule in proxy.deny_rules for source in rule.sources),
        *proxy.never_blocked,
        *(proxy.maintenance.let_through if proxy.maintenance is not None else ()),
        *(proxy.waf.log_only_from if proxy.waf is not None else ()),
    )


def _sources_named(proxy: Proxy) -> tuple[str, ...]:
    """Every source an object names: the one list each reader of them goes through."""

    denied = proxy.deny_from.sources if proxy.deny_from is not None else ()
    return (*_sources_but_denied(proxy), *denied)


def groups_named(proxy: Proxy) -> tuple[str, ...]:
    """The cluster groups an object names anywhere it names sources, in name order.

    Every entry that is neither a range nor a country is a group's name: what
    the generator resolves against the network, and what the network page
    lists as the group's users (26-10-10).
    """

    return tuple(
        sorted(
            {
                name
                for name in _sources_named(proxy)
                if not is_range(name) and not geo.is_country(name)
            }
        )
    )


class BlocklistGroup(tuple[str, ...]):
    """A group whose members are a file on the node, not the network file's (B500).

    Empty here: the addresses are the list the refresh timer fetched, which
    the nodes load from `BLOCKLISTS_DIRECTORY` and swap without a version.
    `_address_acl` writes it as `-f <file>`; anywhere else it would match
    nobody, so `_refuse_unknown_networks` refuses it anywhere but *Denied*.
    """

    __slots__ = ()


BLOCKLISTS_DIRECTORY = "/etc/haproxy/blocklists"


def _refuse_unknown_path_lists(
    proxies: Sequence[Proxy], path_lists: Mapping[str, Patterns]
) -> None:
    """A list an object names and the caller does not know is refused, as a group is (B527).

    Denied paths that silently named nothing would refuse nothing.
    """

    for proxy in proxies:
        denied = proxy.deny_paths
        if denied is None:
            continue
        missing = [name for name in denied.lists if name not in path_lists]
        if missing:
            raise GeneratorError(
                f"{proxy.name} names the path list {missing[0]}, which does not exist; "
                "add it under Settings → Path lists"
            )


def _refuse_unknown_networks(
    proxies: Sequence[Proxy], networks: Mapping[str, Sequence[str]]
) -> None:
    """A restriction that names nothing would be no restriction at all.

    Refused rather than ignored, and that is the whole point: an allowlist that
    silently matched no addresses would deny every visitor, and an allowlist
    silently dropped would admit every visitor. Both are worse than being told
    the name is unknown.
    """

    for proxy in proxies:
        elsewhere = set(_sources_but_denied(proxy))
        for name in groups_named(proxy):
            if isinstance(networks.get(name), BlocklistGroup):
                if name in elsewhere:
                    raise GeneratorError(
                        f"{proxy.name} names the blocklist {name} outside Denied; "
                        "a blocklist can only deny"
                    )
                continue
            if name in networks:
                continue
            known = ", ".join(sorted(networks)) or "none"
            raise GeneratorError(
                f"{proxy.name} names the group {name}, which this cluster does "
                f"not define. Known groups: {known}"
            )


def _refuse_duplicate_names(proxies: Sequence[Proxy]) -> None:
    # One pass, not a count per name (review 2026-10-03, K2): quadratic at 10 000 objects.
    counted = Counter(proxy.name for proxy in proxies)
    duplicates = sorted(name for name, count in counted.items() if count > 1)
    if duplicates:
        raise GeneratorError(f"two objects share a name: {', '.join(duplicates)}")


def _refuse_shared_backend_names(proxies: Sequence[Proxy]) -> None:
    """Every backend the objects produce, under a name no other one has.

    A pool is named by itself since 2026-10-06 (B250), so two objects with a
    pool called `web` meet here, and so do object `a`'s redirect `a-redirect`
    and somebody's pool of that name. HAProxy would refuse either on `-c`,
    pointing at a generated file; said here, it names the objects.
    """

    owners: dict[str, list[str]] = {}
    for proxy in proxies:
        for name in runtime_backends(proxy):
            owners.setdefault(name, []).append(proxy.name)
    shared = sorted(
        f"{name} ({', '.join(sorted(objects))})"
        for name, objects in owners.items()
        if len(objects) > 1
    )
    if shared:
        raise GeneratorError(
            f"a backend name must be unique in the cluster, and two objects use {'; '.join(shared)}"
        )


def _serves_shared(proxy: Proxy, protocol: str) -> bool:
    """Whether this object causes the cluster's shared frontend for a protocol.

    Asking `listen.protocol` alone is not enough: a https object with
    redirect_http also puts a frontend on the http port, and that frontend
    binds the port exactly as firmly as one that named it.
    """

    if proxy.listen.protocol == "tcp":
        return False
    if proxy.listen.protocol == protocol:
        return True
    return protocol == "http" and proxy.listen.redirect_http


#
# What to do about a program that holds a port on every address when the usual
# answer - give it the node's own address - is not one it can take (R2
# 26-10-27, F23). Keyed by the name `ss` gives it. systemd-resolved's LLMNR on
# Debian (Ubuntu ships it off); the Checkmk agent takes a port, not an address.
# The same words in 04-node-prepare's wildcard_advice, held together by a test.
#
HELD_PORT_ADVICE = {
    "systemd-resolve": (
        "Turn off its LLMNR: LLMNR=no in a file under /etc/systemd/resolved.conf.d/,"
        " then systemctl restart systemd-resolved"
    ),
    "cmk-agent-ctl": (
        "The Checkmk agent cannot be given an address: move it to another port with"
        " pull_port in /var/lib/cmk-agent/cmk-agent-ctl.toml"
    ),
}


def held_port_advice(program: str | None) -> str:
    """What to do about `program` on every address of a node."""

    known = HELD_PORT_ADVICE.get(program or "")
    if known is not None:
        return known
    return f"Have {program or 'another program'} listen on the node's own address"


def _refuse_held_ports(
    placed: Sequence[tuple[Vip, Proxy]],
    held: Mapping[tuple[str, int], Sequence[tuple[str, str | None]]],
    ports: Mapping[str, int],
) -> None:
    """A port another program holds on every address of a node, as the nodes said (26-10-15).

    Held on every address is held on the VIP too, and HAProxy or dnsdist then
    cannot bind it there: the deploy fails on that node and rolls back. Said
    here instead, with the program and the node, which is what decides what to
    change. A syslog object is not asked: IPVS takes its datagrams before any
    socket, and binds nothing.
    """

    if not held:
        return
    for vip, proxy in placed:
        protocol = proxy.listen.protocol
        wanted: list[tuple[str, int]] = []
        if protocol == "tcp" and proxy.listen.port is not None:
            wanted.append(("tcp", proxy.listen.port))
        elif protocol == "dns" and proxy.listen.port is not None:
            wanted += [("udp", proxy.listen.port), ("tcp", proxy.listen.port)]
        elif protocol in ports:
            wanted.append(("tcp", ports[protocol]))
        if proxy.listen.redirect_http:
            wanted.append(("tcp", ports["http"]))
        for key in wanted:
            holders = held.get(key)
            if not holders:
                continue
            node, program = holders[0]
            who = program or "another program"
            raise GeneratorError(
                f"{proxy.name} listens on {vip.name} port {key[1]}/{key[0]}, which {who} holds on "
                f"every address of {node}, so it cannot bind there. {held_port_advice(program)},"
                " or choose another port"
            )


def _refuse_shared_listeners(placed: Sequence[tuple[Vip, Proxy]], ports: Mapping[str, int]) -> None:
    """One address and port may be bound exactly once.

    Measured on 3.4.4 rather than assumed: two frontends on one port do not
    kill the process. HAProxy binds with SO_REUSEPORT, both listeners come up,
    and the kernel hands each new connection to one of them at random - so a
    tcp object and an http frontend on one port split the traffic between two
    different readings of the same bytes, and nothing anywhere reports it.
    A crash would at least be noticed, which makes this the only place the
    collision can be caught.

    Only tcp, dns and syslog objects can collide this way. Two http objects on
    one address share a frontend by design; a tcp object is a frontend of its
    own, a dns object a dnsdist listener on UDP and TCP both, a syslog object
    an IPVS virtual server on UDP, and their port is written in the object
    rather than in the cluster.

    Per transport: a syslog object takes the port on UDP only, so it may
    share a number with a tcp object or a cluster's http port, and meets a dns
    object - whose UDP the kernel would hand to IPVS before dnsdist ever saw
    it - and another syslog object.
    """

    taken: dict[tuple[str, int], str] = {}
    datagrams: dict[tuple[str, int], str] = {}
    for vip, proxy in placed:
        if proxy.listen.protocol not in OWN_PORT:
            continue
        port = proxy.listen.port
        if port is None:
            #
            # The model requires a port for tcp and dns, so reaching this means
            # the two layers have drifted. A refusal rather than an assertion,
            # so it survives running with -O.
            #
            raise GeneratorError(
                f"{proxy.name} listens on {proxy.listen.protocol} without naming a port"
            )
        if proxy.listen.protocol in ("dns", "syslog"):
            earlier = datagrams.get((vip.name, port))
            if earlier is not None:
                raise GeneratorError(
                    f"{earlier} and {proxy.name} both listen on {vip.name} port {port}/udp"
                )
            datagrams[(vip.name, port)] = proxy.name
        if proxy.listen.protocol == "syslog":
            continue
        earlier = taken.get((vip.name, port))
        if earlier is not None:
            raise GeneratorError(
                f"{earlier} and {proxy.name} both listen on {vip.name} port {port}"
            )
        for protocol, shared in sorted(ports.items()):
            if shared == port and any(
                other_vip.name == vip.name and _serves_shared(other, protocol)
                for other_vip, other in placed
            ):
                raise GeneratorError(
                    f"{proxy.name} listens on {vip.name} port {port}, which this cluster "
                    f"already serves {protocol} on"
                )
        taken[(vip.name, port)] = proxy.name


def _refuse_shared_section_names(proxies: Sequence[Proxy]) -> None:
    """Sections the objects' texts add must not meet each other or the generator's.

    Each text's names begin with its object's (the model sees to that), but
    `a-b-cache` is a name both `a` and `a-b` may choose, and an object called
    after the generator's prefix could choose one of its names. HAProxy would
    refuse the duplicate on `-c`, pointing at a generated file; said here, it
    names the two objects instead.
    """

    #
    # And not a backend the generator writes: a pool is named by itself since
    # B250, so object `a`'s text may add `a-cache` while object `b` has a pool
    # called `a-cache`.
    #
    backends = {name: proxy.name for proxy in proxies for name in runtime_backends(proxy)}
    owners: dict[str, str] = {}
    for proxy in proxies:
        if proxy.advanced is None:
            continue
        for section in proxy.advanced.placement.sections:
            if section.name in backends:
                raise GeneratorError(
                    f"{proxy.name}: the advanced config's section {section.name} has the name of "
                    f"a backend of {backends[section.name]}"
                )
            if section.name.startswith(f"{PREFIX}-"):
                raise GeneratorError(
                    f"{proxy.name}: the advanced config's section {section.name} begins with "
                    f"{PREFIX}-, which is the generator's"
                )
            other = owners.setdefault(section.name, proxy.name)
            if other != proxy.name:
                raise GeneratorError(
                    f"{other} and {proxy.name} both add a section called {section.name} "
                    f"in their advanced config"
                )


def _refuse_cache_beyond_the_cluster_s(proxies: Sequence[Proxy]) -> None:
    """The caches the objects' texts add, together, within what one node may give them.

    Each cache is held to its own most by the model; this is the sum, which
    only the whole cluster shows (code review 2026-10-30 again, R3).
    """

    sizes = {
        proxy.name: sum(
            advanced_config.cache_megabytes(section)
            for section in proxy.advanced.placement.sections
            if section.kind == "cache"
        )
        for proxy in proxies
        if proxy.advanced is not None
    }
    total = sum(sizes.values())
    if total > advanced_config.CLUSTER_CACHE_MAX_MB:
        named = ", ".join(f"{name} {size} MB" for name, size in sorted(sizes.items()) if size)
        raise GeneratorError(
            f"the caches the advanced config adds come to {total} MB, and a cluster has "
            f"{advanced_config.CLUSTER_CACHE_MAX_MB} MB for them: {named}"
        )


def _refuse_growing_beyond_the_cluster_s(proxies: Sequence[Proxy]) -> None:
    """The tables and rings the objects' texts add, together, within what a node may keep.

    They fill as traffic comes and are kept on every node (code review 2026-10-30
    again, S4), so the cluster's sum is counted with each one full.
    """

    sizes = {
        proxy.name: sum(
            advanced_config.growing_bytes(section)
            for section in proxy.advanced.placement.sections
            if section.kind in ("ring", "backend")
        )
        for proxy in proxies
        if proxy.advanced is not None
    }
    total = sum(sizes.values())
    most = advanced_config.CLUSTER_GROWING_MAX_MB
    if total > most * advanced_config.MEGABYTE:
        named = ", ".join(
            f"{name} {size // advanced_config.MEGABYTE} MB"
            for name, size in sorted(sizes.items())
            if size
        )
        raise GeneratorError(
            f"the tables and rings the advanced config adds come to {total // advanced_config.MEGABYTE} MB "
            f"when full, and a cluster has {most} MB for them: {named}"
        )


def _refuse_shared_hostnames(proxies: Sequence[Proxy]) -> None:
    """A hostname belongs to one object, and the cluster is where that is true.

    Two objects claiming the same hostname is not an override, it is a coin
    toss decided by file order, and the loser is a site that is simply gone.
    The model can only see one object at a time, so this is the first place the
    question can be asked at all.
    """

    owners: dict[str, str] = {}
    for proxy in proxies:
        for hostname in proxy.hostnames:
            if hostname in owners:
                raise GeneratorError(
                    f"{hostname} is claimed by both {owners[hostname]} and {proxy.name}"
                )
            owners[hostname] = proxy.name


def _refuse_redirect_loops(proxies: Sequence[Proxy]) -> None:
    """A redirect that comes back to its own route through other objects is refused.

    The model refuses a loop within one object (B577), and only sees that one.
    Here every object is in view, so a redirect is followed on: to the object
    the cluster gives its host to - an exact name before a `*.suffix` one, as
    the frontend decides (B278); names are the cluster's one each
    (`_refuse_shared_hostnames`) - to the route that wins its path there, and
    on while that is a redirect too. Each redirect route is followed with its
    own path as the request, and a hop is read as HAProxy answers it, `keep_path`
    included (`route_match.redirect_hop`). It stops where the address leaves the
    cluster: a name no object has, or a port other than 80 and 443
    (`redirect_destination`). Back at the route it started from, the browser
    would go round until it gives up, so it is refused, in the form a page
    shows beside the route (review 26-12-12, L2).
    """

    web = [proxy for proxy in proxies if proxy.routes]
    exact = {
        hostname: proxy
        for proxy in web
        for hostname in proxy.hostnames
        if not is_wildcard(hostname)
    }
    wildcard = [proxy for proxy in web if any(is_wildcard(name) for name in proxy.hostnames)]
    ordered = {proxy.name: order_routes(proxy.routes) for proxy in web}

    def onward(route: Route, request: str) -> tuple[Proxy, Route, str] | None:
        hop = redirect_hop(route, request)
        if hop is None:
            return None
        host, path = hop
        owner = exact.get(host) or next(
            (proxy for proxy in wildcard if answers_for(proxy.hostnames, host)), None
        )
        if owner is None:
            return None
        chosen = select(ordered[owner.name], path)
        return None if chosen is None else (owner, chosen, path)

    for proxy in web:
        for index, route in enumerate(proxy.routes):
            if route.redirect is None:
                continue
            passed: list[str] = []
            current: tuple[Proxy, Route, str] | None = (proxy, route, route.path)
            seen: set[tuple[int, str]] = set()
            while (
                current is not None
                and current[1].redirect is not None
                and (id(current[1]), current[2]) not in seen
                and len(seen) < REDIRECT_FOLLOW_LIMIT
            ):
                seen.add((id(current[1]), current[2]))
                current = onward(current[1], current[2])
                if current is None:
                    break
                if current[1] is route:
                    if not passed:
                        break
                    raise GeneratorError(
                        f"{proxy.name}.routes[{index}].redirect.location leads back to this "
                        f"route, {route.path}, through {', '.join(passed)}: a redirect loop",
                        subject=proxy.name,
                        routes=(index,),
                    )
                if current[0].name != proxy.name and current[0].name not in passed:
                    passed.append(current[0].name)


def _frontend_name(vip: Vip, protocol: str) -> str:
    return f"{PREFIX}-{vip.name}-{protocol}"


_GENERATED_FRONTEND = re.compile(rf"{PREFIX}-(.+)-(?:https?|tcp-[0-9]+)")


def frontend_vip(frontend: str) -> str:
    """The VIP a generated frontend serves, read back from `_frontend_name`; empty for any other.

    A connection that failed before a request names only its frontend, and a
    reader knows the VIP (B570).
    """

    found = _GENERATED_FRONTEND.fullmatch(frontend)
    return found.group(1) if found else ""


def _listeners(proxy: Proxy) -> list[tuple[str, str]]:
    """The (protocol, role) listeners an object's routing is written into (B553).

    An http or https object serves on its own protocol's frontend and, when it
    redirects, joins the http one as well; a tcp object has a frontend of its
    own named for its port; dns and syslog are not HAProxy's at all. The
    grouping in `_frontend_file` and `object_frontends` both read this, so what
    the web is told cannot differ from what is written.
    """

    listen = proxy.listen
    if listen.protocol in OUTSIDE_HAPROXY:
        return []
    if listen.protocol == "tcp":
        return [(f"tcp-{listen.port}", "serve")] if listen.port is not None else []
    found = [(listen.protocol, "serve")]
    if listen.redirect_http:
        found.append(("http", "redirect"))
    return found


def object_frontends(proxy: Proxy, vip: Vip) -> list[str]:
    """The generated frontends that route for this object, in the order written."""

    names = [_frontend_name(vip, protocol) for protocol, _role in _listeners(proxy)]
    return list(dict.fromkeys(names))


def backend_name(proxy: Proxy, name: str) -> str:
    """What one of an object's pools or redirects is called in HAProxy (B250).

    A pool is called what the operator named it, and nothing else: the name is
    the `proxy` label HAProxy's exporter gives every metric, so it is what a
    dashboard shows. The model refuses a pool name in the generator's own `mgd-` space, and
    `_refuse_shared_backend_names` makes it unique in the cluster.

    A redirect has no pool to be named after, so it keeps its object's name in
    front of its suffix (`redirect_suffixes`), which never equals a pool name of
    the same object.
    """

    if name in proxy.backends:
        return name
    return f"{proxy.name}-{name}"


def pool_backends(proxy: Proxy) -> list[str]:
    """The object's pools as HAProxy names them: the backends its counters are in."""

    return [backend_name(proxy, name) for name in proxy.backends]


def runtime_backends(proxy: Proxy) -> list[str]:
    """Every backend the generator writes for one object, pools then redirects."""

    redirects = sorted(set(redirect_suffixes(proxy).values()))
    return [*pool_backends(proxy), *(backend_name(proxy, name) for name in redirects)]


#
# HAProxy reads at most 64 words of a line and refuses the file beyond that:
# "too many words, truncating after word 64" (measured on 3.4.7: an `acl`
# with 61 networks passes, with 62 it does not). A list of values - networks,
# server names - is therefore written in lines of at most this many under the
# same ACL name, which HAProxy reads as an OR, as it already reads a country's
# file beside a group (code review 2026-10-30 again, R8).
#
MAX_WORDS = advanced_config.MAX_WORDS
VALUES_PER_LINE = 48


def _value_lines(start: str, values: Sequence[str]) -> list[str]:
    """`start` followed by the values, in as many lines as HAProxy needs."""

    return [
        f"{start} {' '.join(values[at : at + VALUES_PER_LINE])}"
        for at in range(0, len(values), VALUES_PER_LINE)
    ]


def _control_character(
    value: object, where: str, pattern: re.Pattern[str] = unseen.ASCII_CONTROL
) -> tuple[str, str, str] | None:
    """The first text in `value` that holds a control character: where, which, and the text."""

    if isinstance(value, str):
        found = pattern.search(value)
        if found:
            return where, unseen.code_point(found.group()), value
    elif isinstance(value, Advanced):
        #
        # The pasted text is lines by nature. It is read word by word by
        # `advanced.py`, which refuses raw control characters inside a line;
        # what is written is its placed lines, held to the same rule here -
        # the model's own, which keeps a tab. The way in is said as the field
        # and not as the placement's internals.
        #
        inner = _control_character(value.placement, where, unseen.ASCII_CONTROL_BUT_TAB)
        if inner is not None:
            return where, inner[1], inner[2]
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for member in dataclasses.fields(value):
            found_in = _control_character(
                getattr(value, member.name), f"{where}.{member.name}", pattern
            )
            if found_in is not None:
                return found_in
    elif isinstance(value, Mapping):
        for key, item in value.items():
            found_in = _control_character(key, f"{where} key", pattern) or _control_character(
                item, f"{where}[{key!r}]", pattern
            )
            if found_in is not None:
                return found_in
    elif isinstance(value, (list, tuple, set, frozenset)):
        for index, item in enumerate(value):
            found_in = _control_character(item, f"{where}[{index}]", pattern)
            if found_in is not None:
                return found_in
    return None


def _refuse_control_characters(value: object, where: str) -> None:
    """No text in the model holds a control character: no line break, tab or NUL.

    Walks whatever the generator was given - dataclasses, mappings, lists - and
    names the path to the first value that does, so a refusal says where.
    Advanced config is the exception to the tab, as the model is.
    """

    found = _control_character(value, where)
    if found is not None:
        path, character, text = found
        raise GeneratorError(
            f"{path} holds a control character ({character}) in {text[:40]!r}; "
            "refusing to write it into configuration"
        )


def _refuse_long_lines(files: Mapping[str, str]) -> None:
    """No generated line holds more words than HAProxy reads.

    The value lists are split above; this is the gate behind them, so a list
    that grows somewhere else is refused here with its file and line rather
    than by every node's `haproxy -c` on publish.
    """

    for name, content in sorted(files.items()):
        for number, line in enumerate(content.split("\n"), start=1):
            try:
                count = len(advanced_config.words(line))
            except advanced_config.TextError:
                count = len(line.split())
            if count > MAX_WORDS:
                raise GeneratorError(
                    f"{name} line {number} has {count} words, and HAProxy reads {MAX_WORDS}"
                )


def _acl_name(proxy: str, suffix: str) -> str:
    return f"{PREFIX}-{proxy}-{suffix}"


def _lines(*blocks: Iterable[str]) -> str:
    out: list[str] = []
    for block in blocks:
        out.extend(block)
    return "\n".join(out) + "\n"


def _record(
    shared: dict[str, dict[str, list[str]]],
    name: str,
    *,
    listener: Sequence[str] = (),
    routing: Sequence[str] = (),
) -> None:
    """Keep one object's share of the shared file, as it is written.

    An object can appear twice - a site that also redirects plain http sits in
    two groups - so the lines accumulate rather than replace. Groups are walked
    in sorted order, which is what makes the result the same on every run.
    """

    entry = shared.setdefault(name, {"listener": [], "routing": []})
    entry["listener"].extend(listener)
    entry["routing"].extend(routing)


def _frontend_file(
    placed: Sequence[tuple[Vip, Proxy]],
    ports: Mapping[str, int],
    networks: Mapping[str, Sequence[str]],
    unknown_host: UnknownHost | None,
    trusted_proxies: Sequence[str],
    abuse_protection: AbuseProtection | None,
    listings: dict[str, str],
    shared: dict[str, dict[str, list[str]]],
    traffic_logging: bool,
    log_targets: Sequence[LogTarget] = (),
    peers: str | None = None,
    not_logged_from: Sequence[str] = (),
    acme: AcmeChallenge | None = None,
    reservations: Reservations = NOTHING_RESERVED,
    held_ports: Mapping[tuple[str, int], Sequence[tuple[str, str | None]]] | None = None,
    binding_elsewhere: Sequence[tuple[Vip, Proxy]] = (),
    *,
    path_lists: Mapping[str, Patterns],
    vip_tls: Mapping[str, str],
) -> str:
    """Where every request is decided: one frontend per address and protocol.

    `binding_elsewhere` are the objects another program serves on an address -
    dnsdist's, on UDP and TCP both - which write nothing here but take a port
    the challenge's own frontend would need.

    Objects that share an address share a frontend, because an address and
    port can be bound exactly once. Objects on different addresses end up in
    different frontends and cannot reach each other's routes at all, which is
    what makes a second VIP a real separation rather than a label.
    """

    #
    # An https object that redirects plain http needs a listener on port 80 as
    # well, on the same address, whether or not any object actually serves http
    # there. Both land in the same group, so the redirect and a site that
    # really is http cannot end up in two frontends fighting over one port.
    #
    groups: dict[tuple[str, str], list[tuple[Vip, Proxy, str]]] = {}
    tcp: list[tuple[Vip, Proxy]] = []
    for vip, proxy in placed:
        if proxy.listen.protocol == "tcp":
            #
            # A frontend of its own, not a group. A tcp listener has nothing to
            # decide with - no name and no path - so two objects on one port
            # could not be told apart even if HAProxy would bind it twice.
            #
            tcp.append((vip, proxy))
            continue
        for protocol, role in _listeners(proxy):
            groups.setdefault((vip.name, protocol), []).append((vip, proxy, role))

    body: list[str] = []
    #
    # The structured record is the same wherever it goes: the node's own file
    # when traffic logging is on, and every external target either way.
    #
    structured = traffic_logging or bool(log_targets)
    record_format = TRUSTED_TRAFFIC_LOG_FORMAT if trusted_proxies else HTTP_TRAFFIC_LOG_FORMAT
    profiles = ((TRAFFIC_LOG_PROFILE, record_format),) if structured else ()
    for profile, record in profiles if groups else ():
        body.extend(
            (
                "",
                f"log-profile {profile}",
                '    log-tag "haproxy-traffic"',
                #
                # A connection that dies before a request - an SSL handshake
                # failure, a malformed request - is logged at the error step,
                # on every log target the frontend has. Without a format of its
                # own here it landed in the JSONL file as text (measured on a
                # node); with one it is a record like the others (B570).
                #
                f"    on error format {ERROR_TRAFFIC_LOG_FORMAT}",
                f"    on close format {record}",
            )
        )
    fallbacks: list[str] = []
    for key in sorted(groups):
        members = sorted(groups[key], key=lambda member: member[1].name)
        vip = members[0][0]
        protocol = key[1]
        identity = f"{vip.name}-{protocol}"
        #
        # The group's own lines, kept as their own list because they are what
        # every member of this listener is subject to and nothing a member
        # decides. A release manifest fingerprints them per object, so the list
        # must not pick up a sibling's routing on the way past.
        #
        listing = _listing_name(identity, listings, members, protocol)
        terms = vip_tls[vip.name]
        envelope = [
            "",
            f"frontend {_frontend_name(vip, protocol)}",
            f"    guid {frontend_guid(identity)}",
            f"    bind {vip.address}:{ports[protocol]}"
            f"{_tls(members, protocol, listing, terms)}"
            f" guid-prefix {listener_guid_prefix(identity)}",
            *_quic(vip, protocol, ports, identity, listing, terms),
            "    mode http",
            #
            # A connection that closes, or times out, without sending a byte is
            # neither answered nor logged (B575): browsers open connections
            # ahead of time and drop the ones they did not use, and each was a
            # 400 or a 408 in the record of connection errors.
            #
            "    option http-ignore-probes",
            #
            # One line, whether it is for the node's own file, the external
            # receivers or both: rsyslog takes it from there (B286, B287).
            # `option httplog` only with it: without an address of its own the
            # frontend takes the core's `defaults`, and a log format with
            # nowhere to go is a warning on every load (26-11-07, measured on
            # 3.4.7). A core with a `log` line of its own sets the format there.
            #
            *(
                (
                    "    option httplog",
                    f"    log-format {CLASSIC_LOG_FORMAT}",
                    f"    log {TRAFFIC_LOG_SOCKET} len {TRAFFIC_LOG_LENGTH} format local profile {TRAFFIC_LOG_PROFILE} local2",
                )
                if structured
                else ()
            ),
            *(
                (
                    f"    http-request set-var(txn.traffic_method) method,bytes(0,{TRAFFIC_METHOD_BYTES})",
                    "    http-request set-var(txn.traffic_host) "
                    f"req.hdr(host),cut_crlf,bytes(0,{TRAFFIC_HOST_BYTES})",
                    f"    http-request set-var(txn.traffic_path) path,bytes(0,{TRAFFIC_PATH_BYTES})",
                    "    http-request set-var(txn.traffic_version) req.ver,bytes(0,8)",
                )
                if structured
                else ()
            ),
            *(
                (f"    filter spoe engine {WAF_SPOE_ENGINE} config {WAF_DIRECTORY}/spoe.conf",)
                if any(
                    proxy.inspected is not None and role == "serve" for _, proxy, role in members
                )
                else ()
            ),
            *(
                (
                    f"    filter spoe engine {VPATCH_SPOE_ENGINE} "
                    f"config {WAF_DIRECTORY}/vpatch-spoe.conf",
                )
                if any(proxy.patched is not None and role == "serve" for _, proxy, role in members)
                else ()
            ),
            f"    timeout client {TIMEOUT_CLIENT}",
            *_request_id_rules(trusted_proxies),
            *_visitor_rules(trusted_proxies),
            *_acme_rules(acme if protocol == "http" else None),
            *_hsts_rules(members, protocol),
            *_forwarded_rules(protocol, trusted_proxies),
            *_not_logged_rules(not_logged_from),
            *_abuse_rules(abuse_protection, bool(trusted_proxies), peers),
        ]
        #
        # Written after the members in the file, but part of the same envelope:
        # it is the listener's answer for a name no member claims.
        #
        tail: list[str] = []
        if unknown_host is not None:
            tail.append(f"    default_backend {_fallback_name(vip, protocol)}")
            fallbacks.extend(_fallback(vip, protocol, unknown_host))
        body += envelope
        tls_names = _tls_group_names(members, protocol)
        listening = [proxy for _, proxy, _ in members]
        #
        # HAProxy runs every `http-request` and `redirect` rule before any
        # `use_backend`, wherever they are written, and warns when one is
        # written after. So the members' decisions are held back and written
        # together, in member order, after the last of their rules.
        #
        routed: list[str] = []
        for _, proxy, role in members:
            rules, decisions = _frontend_rules(
                proxy,
                role,
                networks,
                path_lists=path_lists,
                tls_names=tls_names,
                trusted=bool(trusted_proxies),
                taken=_taken_names(proxy, listening),
                challenge=acme is not None and protocol == "http",
            )
            body.extend(rules)
            routed.extend(decisions)
            _record(shared, proxy.name, listener=[*envelope, *tail], routing=[*rules, *decisions])
        #
        # The challenge before every member's routes: `use_backend` takes the
        # first that holds, and the members' conditions name a host, which the
        # challenge for any of them also carries.
        #
        if acme is not None and protocol == "http":
            body.append(f"    use_backend {_challenge_backend_name(vip)} if {ACME_CONDITION}")
        body += routed
        body += tail
    for vip, proxy in sorted(tcp, key=lambda member: member[1].name):
        #
        # A tcp object owns its whole frontend, so there is no envelope to
        # separate: the bind line is as much its own as the rules are.
        #
        block = _tcp_frontend(vip, proxy, networks, abuse_protection, peers)
        body.extend(block)
        _record(shared, proxy.name, routing=block)
    if acme is not None:
        challenge_only = sorted(
            {
                members[0][0].name: members[0][0]
                for (name, protocol), members in groups.items()
                if protocol == "https" and (name, "http") not in groups
            }.values(),
            key=lambda vip: vip.name,
        )
        for vip in challenge_only:
            _refuse_challenge_listener(
                vip, ports["http"], [*placed, *binding_elsewhere], reservations, held_ports or {}
            )
            body.extend(_challenge_frontend(vip, ports["http"]))
        #
        # One backend per address that carries the challenge, so it leaves from
        # that address's source as every pool does: a firewall between the
        # cluster and the manager is written against the source address, and a
        # shared backend would leave from whatever the node's routing picks.
        #
        carrying = {vip.name: vip for vip in challenge_only} | {
            members[0][0].name: members[0][0]
            for (_name, protocol), members in groups.items()
            if protocol == "http"
        }
        for name in sorted(carrying):
            body.extend(_challenge_backend(acme, carrying[name]))
    body.extend(fallbacks)
    if not body:
        body = ["", "# No object listens anywhere on this cluster."]
    return _lines(HEADER, body)


ACME_CONDITION = f"{ACME_CHALLENGE}-path"


def _acme_condition() -> list[str]:
    """The condition that holds for a challenge and for nothing that only starts like one.

    A token of the characters certbot makes them of (base64url) after the prefix,
    asked for with GET or HEAD. `path` is the raw path - HAProxy decodes and
    normalises nothing - so `../`, `%2e%2e`, a further `/` and everything else
    under the prefix take the way any other request takes. The two tests are
    joined in a variable because an acl's name cannot be negated as two terms.
    """

    return [
        f"    acl {ACME_CONDITION}-shape path_reg ^/[.]well-known/acme-challenge/[A-Za-z0-9_-]+$",
        f"    acl {ACME_CONDITION}-method method GET HEAD",
        f"    http-request set-var(txn.acme_challenge) bool(true) "
        f"if {ACME_CONDITION}-shape {ACME_CONDITION}-method",
        f"    acl {ACME_CONDITION} var(txn.acme_challenge) -m bool",
    ]


def _acme_rules(acme: AcmeChallenge | None) -> list[str]:
    """The challenge path, let through before anything can refuse it (PL17).

    The first `http-request` rule that decides anything: the path answers from
    every address, so no source list, blocklist, WAF verdict, dynamic block or
    unknown host stops it - the certificate authority's validation servers are
    not the site's clients. Only the logging variables are set before it. The
    redirect to https is the one decision that is not an `http-request` rule,
    and carries `!<condition>` itself.
    """

    if acme is None:
        return []
    return [
        *_acme_condition(),
        f"    http-request allow if {ACME_CONDITION}",
    ]


def _own_backend_guid(name: str) -> str:
    """The GUID of a backend the generator keeps for a VIP rather than for an object.

    Named in the generator's own `mgd-` space, which no pool may take
    (`proxy_model.GENERATED_PREFIX`), so it cannot meet a pool's GUID, whatever
    the objects are called.
    """

    return backend_guid(PREFIX, name)


def _challenge_backend_name(vip: Vip) -> str:
    return f"{PREFIX}-{vip.name}-acme-challenge"


def _challenge_backend(acme: AcmeChallenge, vip: Vip) -> list[str]:
    """The manager, which holds the webroot the validation file is written to.

    Reached from the VIP's source address, as the VIP's pools are (`source_of`):
    without it HAProxy leaves from the node's own address, which a firewall
    written for the source address does not let through (26-11-15, measured in
    a cluster whose traffic to the manager passed a web filter).

    No health check: a manager that is away answers the validation with a
    failure, which is what it would be without one, and a check would only add
    a connection to it every few seconds from each node.
    """

    name = _challenge_backend_name(vip)
    manager = Server(host=acme.address, port=acme.port)
    return [
        "",
        f"backend {name}",
        f"    guid {_own_backend_guid(name)}",
        "    mode http",
        *((f"    source {vip.source}",) if vip.source is not None else ()),
        f"    server manager {_bracketed(acme.address)}:{acme.port}"
        f" guid {server_guid(PREFIX, name, manager)}",
    ]


def _challenge_frontend(vip: Vip, port: int) -> list[str]:
    """Port 80 on an address that has https objects and no http one: the challenge alone.

    Everything else is answered 404 and nothing is redirected: the site has
    asked for no redirect, and this frontend exists for one path.
    """

    identity = f"{vip.name}-http"
    return [
        "",
        f"frontend {_frontend_name(vip, 'http')}",
        f"    guid {frontend_guid(identity)}",
        f"    bind {vip.address}:{port} guid-prefix {listener_guid_prefix(identity)}",
        "    mode http",
        "    option dontlog-normal",
        "    log stdout format raw local0",
        f"    timeout client {TIMEOUT_CLIENT}",
        *_acme_condition(),
        #
        # Conditioned, because every `http-request` rule runs before any
        # `use_backend`: an unconditional answer here would take the challenge too.
        #
        f"    http-request return status 404 if !{ACME_CONDITION}",
        f"    use_backend {_challenge_backend_name(vip)} if {ACME_CONDITION}",
    ]


def _refuse_challenge_listener(
    vip: Vip,
    port: int,
    placed: Sequence[tuple[Vip, Proxy]],
    reservations: Reservations,
    held: Mapping[tuple[str, int], Sequence[tuple[str, str | None]]],
) -> None:
    """The challenge frontend's address and port, which nothing else may bind (PL17).

    The same refusals an http object's port 80 meets, said for the frontend
    that exists because the cluster sends the challenge to the manager.
    """

    for other_vip, proxy in placed:
        if (
            other_vip.name == vip.name
            and proxy.listen.protocol in ("tcp", "dns")
            and proxy.listen.port == port
        ):
            raise GeneratorError(
                f"{proxy.name} listens on {vip.name} port {port}, which the HTTP-01 challenge "
                "needs on a cluster that sends it to the manager. Choose another port, or turn "
                "the cluster's HTTP-01 address off on the HTTP-01 page"
            )
    if reservations.claims(vip.address, port):
        raise GeneratorError(
            f"the HTTP-01 challenge listens on {vip.name} port {port}, which "
            "manual/reservations.yaml reserves for handwritten configuration"
        )
    holders = held.get(("tcp", port))
    if holders:
        node, program = holders[0]
        raise GeneratorError(
            f"the HTTP-01 challenge listens on {vip.name} port {port}/tcp, which "
            f"{program or 'another program'} holds on every address of {node}, so it cannot bind "
            f"there. {held_port_advice(program)}"
        )


def _tcp_frontend(
    vip: Vip,
    proxy: Proxy,
    networks: Mapping[str, Sequence[str]],
    abuse_protection: AbuseProtection | None,
    peers: str | None = None,
) -> list[str]:
    """One raw port, forwarded to one pool.

    Everything the HTTP frontends do with `http-request` happens here at
    connection time instead: there is no request to inspect, so who may connect
    and how fast are the only two questions that can be asked at all - and both
    are answered before a byte is forwarded.
    """

    port = proxy.listen.port
    if port is None:
        raise GeneratorError(f"{proxy.name} listens on tcp without naming a port")
    identity = f"{vip.name}-tcp-{port}"
    lines = [
        "",
        f"frontend {_frontend_name(vip, f'tcp-{port}')}",
        f"    guid {frontend_guid(identity)}",
        f"    bind {vip.address}:{port} guid-prefix {listener_guid_prefix(identity)}",
        "    mode tcp",
        "    option tcplog",
        f"    timeout client {TIMEOUT_CLIENT}",
    ]
    if proxy.allow_from:
        acl = _acl_name(proxy.name, "allow")
        lines += [
            *_address_acl(acl, "src", proxy.allow_from, networks),
            #
            # Rejected at connection time rather than denied at request time:
            # there is no request. The client sees a closed connection, which
            # is all a raw protocol can be told.
            #
            f"    tcp-request connection reject unless {acl}",
        ]
    if proxy.deny_from is not None:
        #
        # Always `deny` here - the model refuses `log` on tcp, which has no
        # traffic record for a logged match to appear on.
        #
        acl = _acl_name(proxy.name, "deny-from")
        lines += [
            *_address_acl(acl, "src", proxy.deny_from.sources, networks),
            f"    tcp-request connection reject if {acl}",
        ]
    if abuse_protection is not None and abuse_protection.max_new_connections is not None:
        window = abuse_protection.window
        lines += [
            _stick_table(window, f"conn_rate({window})", peers),
            "    tcp-request connection track-sc0 src",
            f"    tcp-request connection reject "
            f"if {{ sc_conn_rate(0) gt {abuse_protection.max_new_connections} }}",
        ]
    if proxy.backend is None:
        #
        # The model requires one for tcp, so reaching this means the two layers
        # have drifted. Refused rather than written as `mgd-db-`, which is a
        # name no backend section carries and a configuration HAProxy would
        # then refuse on the node instead of here.
        #
        raise GeneratorError(f"{proxy.name} listens on tcp without naming a backend")
    lines += _tcp_block_lines(proxy, networks)
    limit = proxy.rate_limit
    if limit is not None and limit.max_new_connections is not None:
        #
        # The object's own counter, on the second slot: the first is the
        # cluster's above, and a stream tracks each slot once - a second
        # `track-sc0` would be ignored without a word. The table lives in the
        # object's backend, since a section holds one table and this
        # frontend's is the cluster's.
        #
        table = backend_name(proxy, proxy.backend)
        lines += [
            f"    tcp-request connection track-sc{RATE_COUNTER} src table {table}",
            f"    tcp-request connection reject "
            f"if {{ sc_conn_rate({RATE_COUNTER}) gt {limit.max_new_connections} }}",
        ]
    lines.append(f"    default_backend {backend_name(proxy, proxy.backend)}")
    if proxy.advanced is not None:
        lines.extend(advanced_config.block(proxy.name, proxy.advanced.placement.frontend))
    return lines


def _not_logged_rules(sources: Sequence[str]) -> list[str]:
    """A monitor's answered requests left out of every log stream (B291).

    `http-after-response` runs for every answer, HAProxy's own included, so the
    status it sees is the one the visitor got: a 403 from a rule or the WAF
    engine, or a 503 with no server, is logged from these sources too. Measured
    on 3.4.6, 26-10-12: from the source, 200 silent in both the classic and the
    structured stream while 403 and 503 were written; from any other, all three.
    By the connection's address and nothing else - a header would let anyone
    quiet their own requests.
    """

    if not sources:
        return []
    return [
        f"    acl {NOT_LOGGED_ACL} src {' '.join(sources)}",
        f"    http-after-response set-log-level silent if {NOT_LOGGED_ACL} {{ status lt 400 }}",
    ]


def _forwarded_rules(protocol: str, trusted_proxies: Sequence[str]) -> list[str]:
    """What the backend is told about a visitor it never speaks to directly.

    Behind a proxy an application has no way of its own to learn who connected
    or how. Measured on this machine: a request that arrived over TLS reached
    the backend as plain HTTP carrying only `host`, `user-agent` and `accept`.
    The client address and the scheme exist only here, and are lost unless they
    are written into headers.

    The scheme matters more than it looks. An application that believes it is
    reached over plain http builds `http://` redirects, the proxy sends the
    visitor back to https, and the login loops - a proxy fault that reads as an
    application fault.

    Every one of these headers is deleted before it is set, and that is the
    whole security of the arrangement: they are ordinary request headers, so a
    visitor can send `X-Forwarded-For: 127.0.0.1` and claim to be anybody.
    Believing one is worse than having none. The exception is a request that
    arrives from an address the cluster named as a trusted proxy, which is a
    machine that has already established these facts and whose chain should be
    extended rather than thrown away.

    `option forwardfor` sits in the backend, since that is the only section
    HAProxy takes it in, and it appends rather than replaces - so behind a
    trusted proxy the address it adds extends the chain.
    """

    # The acl itself is declared with the request ID's rules, which come first.
    condition = f" unless {TRUSTED_ACL}" if trusted_proxies else ""
    return [
        f"    http-request del-header X-Forwarded-For{condition}",
        f"    http-request del-header X-Forwarded-Proto{condition}",
        f"    http-request del-header X-Forwarded-Host{condition}",
        f"    http-request set-header X-Forwarded-Proto {protocol}{condition}",
        f"    http-request set-header X-Forwarded-Host %[req.hdr(host),field(1,:),lower]{condition}",
    ]


def _request_id_rules(trusted_proxies: Sequence[str]) -> list[str]:
    """The request's ID, set before any rule can answer it (B523).

    First among the decisions, before the ACME challenge's `allow`, which ends
    the `http-request` rules: a request refused by an access rule, a block or
    the WAF carries its ID in the record too. The trusted proxies' acl is
    declared here, as the first rule that names it. `set-header` replaces every
    `X-Request-ID` the client sent, so the backend sees one, and it is this.
    """

    header = REQUEST_ID_HEADER
    lines: list[str] = []
    if trusted_proxies:
        lines.extend(_value_lines(f"    acl {TRUSTED_ACL} src", sorted(trusted_proxies)))
        lines.append(
            f"    http-request set-var(txn.request_id) req.fhdr({header}) if {TRUSTED_ACL} "
            f"{{ req.fhdr_cnt({header}) eq 1 }} {{ req.fhdr({header}) -m reg {REQUEST_ID_FORM} }}"
        )
    #
    # Without a trusted proxy there is no ID to keep, and none is asked about.
    #
    kept = " unless { var(txn.request_id) -m found }" if trusted_proxies else ""
    return [
        *lines,
        f"    http-request set-var(txn.request_id) uuid(7){kept}",
        f"    http-request set-header {header} %[var(txn.request_id)]",
    ]


def _visitor_rules(trusted_proxies: Sequence[str]) -> list[str]:
    """Who asked, for the traffic record and the WAF engines; nothing without a trusted proxy.

    The last X-Forwarded-For element, as the access rules and the limits read
    it. A trusted proxy that names nobody, or something that is no address, is
    recorded itself: `set-var` keeps the first value when the header yields no
    address (measured on 3.4.11, 26-12-24). Before any rule that can end the
    request, so a refused one names its visitor too. The trusted proxies' acl
    is `_request_id_rules`'.
    """

    if not trusted_proxies:
        return []
    return [
        "    http-request set-var(txn.visitor) src",
        f"    http-request set-var(txn.visitor) req.hdr_ip(X-Forwarded-For,-1) if {TRUSTED_ACL}",
    ]


def _stick_table(window: str, stored: str, peers: str | None) -> str:
    """One generated stick table, shared with the other nodes when peers is named (B270)."""

    line = (
        f"    stick-table type {TABLE_KEY} size {ABUSE_TABLE_SIZE} expire {window} store {stored}"
    )
    return f"{line} peers {peers}" if peers else line


def _abuse_rules(
    protection: AbuseProtection | None, trusted: bool, peers: str | None = None
) -> list[str]:
    """A brake on one source address that is plainly not a visitor.

    The table lives in the frontend because the address is what gets flooded,
    not the site. `expire` is one window: an entry that has stopped counting
    has nothing left to say, and a longer life would only hold memory.

    Refused with 429 rather than dropped silently. A client that is merely
    misconfigured - a retry loop, a monitoring script - can read a status code
    and be fixed; a silent drop looks like a network fault and gets debugged
    for an afternoon.

    Behind a trusted proxy the address to count is not the one the connection
    came from - that is the proxy, and counting it would see one client making
    all the traffic in the world and refuse everybody within one window. The
    forwarded address is counted instead, and the *last* element of the header
    rather than the first: a visitor may put anything in front, and the last
    entry is the one the trusted proxy wrote from what it actually saw.
    Measured here - two visitors behind one proxy, and braking the noisy one
    left the other served.
    """

    if protection is None:
        return []
    window = protection.window
    #
    # Errors are counted by hand from the servers' answers (`gpc0`, below), not
    # with `http_err_rate`: that counts HAProxy's own 429 too, so a client over
    # the error limit that kept sending stayed refused by its own refusals, even
    # when the servers gave it no errors any more (B425, measured on 3.4.7).
    #
    # A rule carries one condition, so the exception is written as a negated
    # ACL alongside the counter rather than as a second `unless` - which parses
    # as an ACL named "unless" and is refused by HAProxy, measured here.
    #
    stored = f"http_req_rate({window}),gpc_rate(1,{window})"
    lines = [_stick_table(window, stored, peers)]
    if trusted:
        #
        # Two rules with opposite conditions rather than one: HAProxy takes the
        # first that matches, so a request through the proxy is counted by the
        # forwarded address and every other request by the address it came
        # from. A request from a trusted proxy with no header at all matches
        # neither and is counted by nothing, which is the right answer - there
        # is no address to hold responsible.
        #
        lines.append(f"    http-request track-sc0 req.hdr_ip(X-Forwarded-For,-1) if {TRUSTED_ACL}")
        lines.append(f"    http-request track-sc0 src unless {TRUSTED_ACL}")
    else:
        lines.append("    http-request track-sc0 src")

    for fetch, limit in (
        ("sc_http_req_rate(0)", protection.max_requests),
        ("sc_gpc_rate(0,0)", protection.max_errors),
    ):
        if limit is not None:
            lines.append(f"    http-request deny deny_status 429 if {{ {fetch} gt {limit} }}")
    if protection.max_errors is not None:
        #
        # An error is a 4xx the server gave. `http-response` does not run for an
        # answer HAProxy gives itself - this 429, the dynamic block's refusal,
        # the WAF's deny, a 503 with no server - so a refusal cannot sustain
        # itself. Measured on 3.4.7 in a frontend rule. Nothing is counted for
        # a request that is not tracked (a trusted proxy with no header).
        #
        lines.append("    http-response sc-inc-gpc(0,0) if { status 400:499 }")
    return lines


def _listing_name(
    identity: str,
    listings: dict[str, str],
    members: Sequence[tuple[Vip, Proxy, str]],
    protocol: str,
) -> str:
    """Name this listener's certificate list, and produce it in the same breath.

    Named after the frontend it belongs to, so a file and the line that reads
    it can be matched without following an index.

    Nothing at all for a listener that serves no TLS. A plain http frontend has
    no `crt-list` on its bind line, and a file nothing names would still be
    published, deployed and read by whoever went looking for what uses it.
    """

    if protocol != "https":
        return ""
    name = f"{identity}{CRT_LIST_SUFFIX}"
    listings[name] = _crt_list(members)
    return name


def _crt_list(members: Sequence[tuple[Vip, Proxy, str]]) -> str:
    """Every certificate this listener may serve, and any terms of its own.

    One listener, many certificates, chosen per connection by SNI - and HAProxy
    will hold one of them to different terms than the next, which is what lets
    a site with a requirement of its own keep sharing an address. The options
    ride on the certificate's line; the bind line's policy applies to every
    line that names none.

    Each object owns one line with explicit SNI filters. HAProxy may therefore
    load one certificate on several lines and choose the object's terms by the
    name offered in the handshake. Keeping the line per object also keeps its
    release-manifest fingerprint independent of a sibling.
    """

    lines: list[str] = []
    certificates: list[str] = []
    for _, proxy, role in members:
        certificate = proxy.listen.certificate
        if role != "serve" or certificate is None:
            continue
        certificates.append(certificate)
        lines.append(_certificate_terms(certificate, proxy.listen.tls_policy, proxy.hostnames))
    fallback = _certificate_terms(sorted(certificates)[0], None)
    return "".join(f"{line}\n" for line in (fallback, *sorted(lines)))


def _certificate_terms(certificate: str, policy: str | None, hostnames: Sequence[str] = ()) -> str:
    """One line of a certificate list: the file, and any terms of its own."""

    options = "" if policy is None else f" [{TLS_POLICIES[policy].strip()}]"
    filters = "" if not hostnames else f" {' '.join(sorted(hostnames))}"
    return f"{NODE_CERTIFICATE_DIR}/{certificate}.pem{options}{filters}"


def _certificate_line(proxy: Proxy) -> str:
    """The line this object puts in its listener's certificate list.

    The same writer the list itself uses, not a second rendering of the same
    rule: a manifest that fingerprinted a certificate one way while the node
    was served another would report a difference nobody made, or miss one
    somebody did.

    Empty for an object that terminates no TLS. `_crt_list` writes a line only
    for a member serving under a certificate, and this answers for the same
    member.
    """

    certificate = proxy.listen.certificate
    if proxy.listen.protocol != "https" or certificate is None:
        return ""
    return f"{_certificate_terms(certificate, proxy.listen.tls_policy, proxy.hostnames)}\n"


def _tls(members: Sequence[tuple[Vip, Proxy, str]], protocol: str, listing: str, terms: str) -> str:
    """The TLS half of a bind line: where this listener's certificates are listed.

    A list in a file of its own rather than a run of `crt` arguments, because a
    `crt` argument carries no terms - and a site that needs its own is the
    whole point of B82b. The path is relative to this file's directory, which
    `default-path config` in `core/haproxy.cfg` is what makes work: the node
    validates a copy of the release at a different path before installing it,
    and an absolute path would have to be rewritten to be checked at all.

    The bind line keeps the VIP's policy, or its TLS profile (B579), as
    `terms`. It applies to every certificate whose own line names none, which
    is the normal case.
    """

    if protocol != "https":
        return ""
    #
    # Absent, the listener takes whatever `core/` sets. Written only where the
    # cluster named a policy, because a bind line overrides `core/` in both
    # directions and a default here could loosen a cluster nobody looked at.
    #
    vip = members[0][0]
    return f" ssl crt-list ../{CRT_LIST_TARGET}/{listing} alpn {ALPN}{terms}{_strict_sni(vip)}"


def _strict_sni(vip: Vip) -> str:
    """` strict-sni` where the VIP asks for it (B502); the same word on every TLS bind of it."""

    return " strict-sni" if vip.strict_sni else ""


#
# How long a client may remember that this address speaks HTTP/3 (B280). A
# day: long enough to matter, short enough that switching it off is not a
# week of clients trying QUIC first - and a client that cannot reach UDP
# falls back to TCP on its own either way.
#
ALT_SVC_MAX_AGE = 86400


def _quic(
    vip: Vip, protocol: str, ports: Mapping[str, int], identity: str, listing: str, terms: str
) -> list[str]:
    """The same listener over QUIC, and the header that tells clients it is there (B280).

    The same certificates and the same TLS policy as the TCP bind beside it;
    QUIC carries TLS 1.3 alone, which the network's loader holds the policy
    to. `alt-svc` is set with `http-after-response` so it reaches every
    answer, the ones HAProxy writes itself included - the maintenance page,
    the answer for an unknown name, a redirect - which `http-response` does
    not (measured on 3.4.6).
    """

    if protocol != "https" or not vip.http3:
        return []
    family = "quic6" if ":" in vip.address else "quic4"
    port = ports[protocol]
    return [
        f"    bind {family}@{vip.address}:{port} ssl crt-list ../{CRT_LIST_TARGET}/{listing}"
        f" alpn h3{terms}{_strict_sni(vip)} guid-prefix {listener_guid_prefix(identity + '-quic')}",
        f'    http-after-response set-header alt-svc "h3=\\":{port}\\"; ma={ALT_SVC_MAX_AGE}"',
    ]


def _refuse_udp_conflicts(placed: Sequence[tuple[Vip, Proxy]], ports: Mapping[str, int]) -> None:
    """HTTP/3's UDP port is the https port, and a dns or syslog object may hold it (B280)."""

    port = ports.get("https")
    quic = {vip.address for vip, proxy in placed if vip.http3 and proxy.listen.protocol == "https"}
    for vip, proxy in placed:
        if (
            proxy.listen.protocol in ("dns", "syslog")
            and vip.address in quic
            and proxy.listen.port == port
        ):
            raise GeneratorError(
                f"{proxy.name} takes UDP port {port} on {vip.address}, which HTTP/3 on VIP "
                f"{vip.name} serves on; move one of them"
            )


def _refuse_http3_without_tls13(placed: Sequence[tuple[Vip, Proxy]]) -> None:
    """An object held to TLS 1.2 on a VIP with HTTP/3, which is TLS 1.3 alone (review 26-12-23, R44).

    The VIP's own choice is held to it in `_vip_tls_terms`. An object's was
    not: every browser was told of an HTTP/3 the object can never answer on.
    """

    for vip, proxy in placed:
        policy = proxy.listen.tls_policy
        if (
            vip.http3
            and proxy.listen.protocol == "https"
            and policy is not None
            and not BUILT_IN_PROFILES[policy].speaks_tls13
        ):
            raise GeneratorError(
                f"{proxy.name} is TLS 1.2 only, and the VIP {vip.name} serves HTTP/3, which needs "
                "TLS 1.3; choose another TLS policy for the object, or a VIP without HTTP/3",
                subject=proxy.name,
            )


def _allow_rules(
    proxy: Proxy, networks: Mapping[str, Sequence[str]], host: str, trusted: bool = False
) -> list[str]:
    """Who gets an answer, when the answer is not for everybody.

    Written as a deny rather than as a condition on `use_backend`, so that a
    restricted object refuses a visitor outright instead of falling through to
    whatever the next matching rule happens to be. `http-request` rules run
    before routing, which is the right moment for this question.
    """

    if not proxy.allow_from:
        return []
    acl = _acl_name(proxy.name, "allow")
    return [
        *_address_acl(acl, _client_fetch(trusted), proxy.allow_from, networks),
        f"    http-request deny deny_status 403 if {host} !{acl}",
    ]


MAPS_DIRECTORY = "/etc/haproxy/maps"


def _address_acl(
    acl: str, fetch: str, entries: Sequence[str], networks: Mapping[str, Sequence[str]]
) -> list[str]:
    """One address condition: groups and ranges inline, each country from its file.

    Lines with one ACL name are read by HAProxy as an OR, so a list mixing
    `office` and `country:SE` is one condition. The file is named by the
    country alone; its networks are written by `_country_files`, and the
    nodes' validation already points `/etc/haproxy/maps/` at the candidate's
    own copy.
    """

    lines = []
    cidrs = _cidrs(entries, networks)
    if cidrs:
        lines.extend(_value_lines(f"    acl {acl} {fetch}", cidrs))
    for entry in sorted(e for e in entries if isinstance(networks.get(e), BlocklistGroup)):
        lines.append(f"    acl {acl} {fetch} -f {BLOCKLISTS_DIRECTORY}/{entry}.lst")
    for entry in sorted(entry for entry in entries if geo.is_country(entry)):
        lines.append(f"    acl {acl} {fetch} -f {MAPS_DIRECTORY}/{geo.file_name(geo.code(entry))}")
    return lines


def countries_named(proxies: Sequence[Proxy]) -> frozenset[str]:
    """Every country some object names, as the database spells it (`SE`)."""

    return frozenset(
        geo.code(entry)
        for proxy in proxies
        for entry in _sources_named(proxy)
        if geo.is_country(entry)
    )


def _country_files(proxies: Sequence[Proxy], countries: geo.Countries | None) -> dict[str, str]:
    """One file of networks per country named, headed by the database's date.

    The date is what tells a reader - and the staleness check - which data a
    cluster runs. A country named with no reader to answer for it is refused:
    a rule that silently matched nobody would admit everyone it meant to
    refuse, and refuse everyone it meant to admit.
    """

    named = countries_named(proxies)
    if not named:
        return {}
    if countries is None:
        raise GeneratorError(
            f"objects name countries ({', '.join(sorted(named))}) and no location data was given"
        )
    missing = sorted(named - set(countries.networks))
    if missing:
        raise GeneratorError(f"no location data for: {', '.join(missing)}")
    return {
        geo.file_name(country): (
            f"# IPFire Location {countries.stamp} (CC BY-SA 4.0) {country}\n"
            + "".join(f"{network}\n" for network in countries.networks[country])
        )
        for country in sorted(named)
    }


def _path_list_files(
    proxies: Sequence[Proxy], path_lists: Mapping[str, Patterns]
) -> dict[str, str]:
    """One file per path list an object names: prefixes with a trailing slash, fragments as checked.

    Written whole on every publish, as the country files are, from the
    lists the version carries (B532).
    """

    named = sorted(
        {
            name
            for proxy in proxies
            if proxy.deny_paths is not None
            for name in proxy.deny_paths.lists
        }
    )
    return {
        map_file_name(name): f"# Path list {name}\n"
        + "".join(
            f"{path}\n" if path_lists[name].match == "contains" else f"{path.lower()}/\n"
            for path in path_lists[name].paths
        )
        for name in named
    }


def _cidrs(entries: Sequence[str], networks: Mapping[str, Sequence[str]]) -> list[str]:
    """Group names resolved to the cluster's ranges, literal ranges kept."""

    return sorted(
        {
            cidr
            for entry in entries
            if not geo.is_country(entry)
            for cidr in ((entry,) if is_range(entry) else networks[entry])
        }
    )


def _uses_sources(proxy: Proxy) -> bool:
    return bool(
        proxy.allow_from
        or proxy.deny_from is not None
        or any(rule.sources for rule in proxy.deny_rules)
        or (proxy.maintenance is not None and proxy.maintenance.let_through)
        or (proxy.waf is not None and proxy.waf.sparing)
    )


def _client_fetch(trusted: bool) -> str:
    """Where an address condition reads the visitor from (B227, question 1).

    Without a trusted proxy that is the connection, as it always was, and the
    generated text is unchanged. Behind one it is the address `_client_rules`
    took from the last X-Forwarded-For element - the same reading the rate
    limit counts - since the connection is then the proxy, and a list held
    against it would admit or refuse every visitor at once.
    """

    return "var(txn.client) -m ip" if trusted else "src"


def _client_rules(proxy: Proxy, host: str, trusted: bool) -> list[str]:
    """The visitor's address, once per object that asks about addresses.

    A request from a trusted proxy that carries no header gets no address at
    all: an allowlist then refuses it and a denylist lets it pass, the same
    answer the rate limit gives - there is no address to hold responsible.
    """

    if not trusted or not _uses_sources(proxy):
        return []
    return [
        f"    http-request set-var(txn.client) req.hdr_ip(X-Forwarded-For,-1) "
        f"if {host} {TRUSTED_ACL}",
        f"    http-request set-var(txn.client) src if {host} !{TRUSTED_ACL}",
    ]


HEADER_MATCH_FLAGS = {"equals": "str", "prefix": "beg", "contains": "sub"}


def _rule_block(
    proxy: Proxy,
    block_for: str,
    condition: str,
    trusted: bool,
    exempt_source: str,
    exempt_forwarded: str,
    *,
    reason: str = "rule",
) -> list[str]:
    """A `block` rule's match, placed in the object's table for the rule's time (B517, 10; B525).

    Tracked on the mark's counter as a limit's entry is (`_http_block_lines`),
    keyed on the visitor - the forwarded address behind a trusted proxy, never
    the proxy - and stamped with the reason `rule`. Its expiry is the table's,
    the rule's `block_for`, and every later match starts it again. The counter
    is the dynamic block's mark, and that is no clash: the match is refused in
    the frontend by `_verdict` after these lines and never reaches a pool,
    where the mark is used. An address that is never blocked is not tracked,
    so the stamp, which acts on the tracked entry alone, does nothing for it.
    The requests after the match meet the block in the pools.
    """

    blocked = rule_block_table(proxy.name, block_for)
    mark = f"    http-request track-sc{BLOCK_MARK_COUNTER}"
    if trusted:
        tracked = [
            f"{mark} req.hdr_ip(X-Forwarded-For,-1) table {blocked} "
            f"if {condition} {TRUSTED_ACL}{exempt_forwarded}",
            f"{mark} src table {blocked} if {condition} !{TRUSTED_ACL}{exempt_source}",
        ]
    else:
        tracked = [f"{mark} src table {blocked} if {condition}{exempt_source}"]
    return [
        *tracked,
        f"    http-request sc-set-gpt(0,{BLOCK_MARK_COUNTER}) {BLOCK_REASON_BY_NAME[reason]} "
        f"if {condition}",
    ]


def _refusal(condition: str, name: str, status: int) -> list[str]:
    """The refusal of a condition that reads the path or the query of a request.

    By the name the line before it has just written, not by the condition a
    second time. HAProxy 3.5 writes a notice for every `http-request deny`
    whose condition reads `path` or `query`, on each start and each check: such
    a rule may be passed by another spelling of the same request. That is what
    `_access_path_rules` and the query guards are for, and a page of notices on
    every deploy would hide the one that says something. Its own word against
    them, `no-warn`, is refused by 3.4 as unknown; this reads the same on both
    (measured on 3.4.11 and 3.5.2, 26-12-25).

    The name can only be there from that line: a request that met it earlier
    was refused then. And it is always there: a limit on the variables' memory is
    refused at the publish (`variable_limits`).
    """

    return [
        f"    http-request set-var(txn.rule) str({name}:deny) if {condition}",
        f"    http-request deny deny_status {status} if {{ var(txn.rule) -m str {name}:deny }}",
    ]


def _verdict(
    condition: str, name: str, mode: str, *, status: int = 403, reads_request: bool = False
) -> list[str]:
    """What a matched rule does, and the name it leaves on the traffic record.

    A logged match keeps the first rule that met the request, so the record
    names the rule that would have refused it first; a refusal names itself
    whatever was logged before, since that is the rule that answered.
    `reads_request` says that the condition can look at the path or the query
    (`_refusal`).
    """

    if mode == "log":
        return [
            f"    http-request set-var(txn.rule) str({name}:log) "
            f"if {condition} !{{ var(txn.rule) -m found }}"
        ]
    #
    # `block` answers its match as `deny` does, and the record says `deny`:
    # this request was refused by the rule. The block is told by the record
    # of the requests after it, `dynamic-block/rule:deny` (B517, 10).
    #
    if reads_request:
        return _refusal(condition, name, status)
    return [
        f"    http-request set-var(txn.rule) str({name}:deny) if {condition}",
        f"    http-request deny deny_status {status} if {condition}",
    ]


#
# The path an access rule reads (review 2026-10-04 F2, B242): percent-decoded,
# with runs of slashes made one, as nginx matches its locations. HAProxy's own
# `path` is neither, so `/%61dmin`, `//admin` and `/admin%2Fx` passed a rule on
# `/admin` to a backend that serves them as `/admin` (measured in 3.4.6).
# `normalize-uri` would do it but is experimental in 3.4.6, and missed `%2F`
# and `%2e%2e` (measured). Dot segments are not resolved but refused - see
# `_access_path_rules`. The backend still gets the path as it was sent.
#
# And read as the backends that are least strict read it (review 26-10-09, F1):
# lowercased, as IIS ignores case; with `;parameters` cut from each segment, as
# Java servers do (`/admin;jsessionid=1`); and with dots and spaces cut from a
# segment's end, as Windows does (`/admin.`, `/admin%20`). Measured on 3.4.6:
# each of those passed a rule on `/admin` before. A rule on `/admin` then also
# refuses `/Admin` behind a backend that tells them apart - a path nobody uses.
# Regular expressions without groups, which converter arguments cannot hold.
#
ACCESS_PATH_EXPRESSION = (
    r"path,url_dec,lower,regsub(;[^/]*,,g),regsub([.\x20]+/,/,g),"
    r"regsub([.\x20]+$,,g),regsub(/+,/,g)"
)
ACCESS_PATH = "var(txn.access_path)"
#
# Set when a request has a query that `url_dec(1)` cannot decode, for the query
# guards of the object's rules to read (`_access_rules`).
#
QUERY_UNREADABLE = "txn.query_unreadable"
#
# A control character once decoded - `%00`, a line break - which no browser
# sends and some servers cut a path at. Refused as dot segments are.
#
CONTROL_CHARACTER = r"%(0[0-9a-f]|1[0-9a-f]|7f)"
#
# A `.` or `..` segment once decoded. A regular expression with no groups cannot
# resolve them however often it is applied (`/././…` always leaves one), and
# converter arguments cannot hold the groups that could; an ACL pattern can.
# Browsers resolve them before sending, so a request that still has one was
# written by hand. A backslash is refused the same way (B450, X03): IIS and
# Windows read it as a slash, so `/admin\x` is `/admin/x` to them, and a browser
# never sends one. Written twice because the configuration reads `\\` as one.
#
DOT_SEGMENT = r"(^|/)\.\.?(/|$)|\\\\"


def _access_path_rules(proxy: Proxy, host: str) -> list[str]:
    """The path the access rules read, and the refusal of dot segments and control characters.

    Only on an object with a rule or a path limit on a path other than every
    path. The refusal is 400, as nginx answers a path that leaves the root, and
    follows the rules it protects: it refuses when any of them refuses and only
    looks when all of them only look. A path limit always refuses (B520): a
    `/./login` the limit only looked at would be a way around it.
    """

    rules = [
        rule
        for rule in proxy.deny_rules
        if rule.path is not None and not path_is_every_path(rule.path, rule.path_match)
    ]
    limited = any(
        not path_is_every_path(limit.path, limit.path_match) for limit in proxy.path_limits
    )
    denied = proxy.deny_paths
    if not rules and not limited and denied is None:
        return []
    dots = _acl_name(proxy.name, "path-dots")
    controls = _acl_name(proxy.name, "path-chars")
    read = _acl_name(proxy.name, "path-read")
    given = _acl_name(proxy.name, "path-given")
    #
    # A path `url_dec` cannot decode (`%zz`, a last `%`, IIS's `%u002e`) leaves
    # the variable unset, and then no ACL that reads it - nor the dot-segment
    # test, which decodes itself - matches: the whole path protection was
    # gone for the request (review 26-11-24, PW01). Such a path is refused as a
    # control character is, in the same mode, and no browser sends one.
    #
    # A request with no path at all - `OPTIONS *`, `CONNECT host:port` - leaves
    # it unset too, and has nothing a path rule could match: it goes on, as it
    # does to an object without one (review 26-11-24, PWA02).
    #
    lines = [
        f"    http-request set-var(txn.access_path) {ACCESS_PATH_EXPRESSION} if {host}",
        f"    acl {given} path -m found",
        f"    acl {read} {ACCESS_PATH} -m found",
        f"    acl {dots} path,url_dec -m reg {DOT_SEGMENT}",
        f"    acl {controls} path -m reg -i {CONTROL_CHARACTER}",
    ]
    for condition, name in (
        (f"{host} {given} !{read}", "path-chars"),
        (f"{host} {dots}", "path-dots"),
        (f"{host} {controls}", "path-chars"),
    ):
        if (
            limited
            or any(rule.mode in ("deny", "block") for rule in rules)
            or (denied is not None and denied.mode in ("deny", "block"))
        ):
            lines += _refusal(condition, name, 400)
        else:
            lines += _verdict(condition, name, "log")
    return lines


def _fragment_pattern(fragment: str) -> str:
    # Quoting alone does not stop ACL option parsing.
    end_options = "-- " if fragment.startswith("-") else ""
    return f"{end_options}'{fragment}'"


class _RuleCondition(NamedTuple):
    """What a rule needs to match: the ACLs it declares and the words of its condition."""

    lines: list[str]
    parts: list[str]
    query: str | None


def _rule_condition(
    proxy: Proxy,
    rule: AccessRule,
    index: int,
    host: str,
    fetch: str,
    networks: Mapping[str, Sequence[str]],
) -> _RuleCondition:
    """A rule's condition, built once: its ACLs and the words that join them.

    The rule refuses with it, and its query guard (`_access_rules`) uses the
    same words with the query test replaced, so the guard looks at exactly the
    requests the rule looks at.
    """

    prefix = f"rule{index}"
    lines: list[str] = []
    condition = [host]
    query_acl = None
    if rule.path is not None:
        acl = _acl_name(proxy.name, f"{prefix}-path")
        if path_is_every_path(rule.path, rule.path_match):
            #
            # Every path, as for a route: the host alone says it. `/` inside the
            # path is the same, and a path test for it would only be one more
            # thing for `_access_path_rules` to guard.
            #
            pass
        elif rule.path_match == "contains":
            # A decoded /.../ disappears during normalization, but only
            # normalization reveals /ab/c in /ab;x/c. Either is a hit.
            pattern = _fragment_pattern(rule.path)
            lines += [
                f"    acl {acl} path,url_dec,lower -m sub {pattern}",
                f"    acl {acl} {ACCESS_PATH} -m sub {pattern}",
            ]
            condition.append(acl)
        elif rule.path_match == "exact":
            lines += [
                f"    acl {acl} {ACCESS_PATH} -m str {rule.path.lower()}",
                f"    acl {acl} {ACCESS_PATH} -m str {rule.path.lower()}/",
            ]
            condition.append(acl)
        else:
            lines += [
                f"    acl {acl} {ACCESS_PATH} -m str {rule.path.lower()}",
                f"    acl {acl} {ACCESS_PATH} -m beg {rule.path.lower()}/",
            ]
            condition.append(acl)
    if rule.methods:
        acl = _acl_name(proxy.name, f"{prefix}-method")
        lines.append(f"    acl {acl} method {' '.join(rule.methods)}")
        condition.append(acl)
    if rule.query_contains is not None:
        acl = _acl_name(proxy.name, f"{prefix}-query")
        pattern = _fragment_pattern(rule.query_contains)
        lines.append(f"    acl {acl} query,url_dec(1),lower -m sub {pattern}")
        condition.append(acl)
        query_acl = acl
    if rule.header is not None:
        acl = _acl_name(proxy.name, f"{prefix}-header")
        #
        # `req.fhdr`, not `req.hdr`: the latter splits a value at its
        # commas, so `contains` would never see a value that has one.
        #
        test = "found"
        if rule.header.match != "present":
            test = f"{HEADER_MATCH_FLAGS[rule.header.match]} '{rule.header.value}'"
        lines.append(f"    acl {acl} req.fhdr({rule.header.name}) -m {test}")
        condition.append(acl)
    if rule.sources:
        acl = _acl_name(proxy.name, f"{prefix}-source")
        lines.extend(_address_acl(acl, fetch, rule.sources, networks))
        condition.append(f"!{acl}" if rule.source_negate else acl)
    return _RuleCondition(lines, condition, query_acl)


def _access_rules(
    proxy: Proxy,
    networks: Mapping[str, Sequence[str]],
    host: str,
    trusted: bool,
    path_lists: Mapping[str, Patterns],
) -> list[str]:
    """What an object refuses, in the order written (Fas 21).

    `deny_from`, the path guards, the query guards (and the variable they read),
    `deny_paths`, `deny_rules`, `max_request_body`, the length limits of the
    path and the query, and last the path limits (`_path_limit_rules`).

    After `allow_from` and before routing, as `_allow_rules` is: a refusal
    has to come before any `use_backend` could send the request on.
    """

    lines: list[str] = []
    fetch = _client_fetch(trusted)
    if proxy.deny_from is not None:
        #
        # A blocklist is a condition of its own and names itself on the record,
        # so that whoever looks for why a visitor was refused knows which list
        # to make the exception in (26-12-25). What the object names itself
        # comes first; then the lists by name, and the first that holds the
        # address is the one recorded.
        #
        sources = proxy.deny_from.sources
        lists = sorted({e for e in sources if isinstance(networks.get(e), BlocklistGroup)})
        own = [entry for entry in sources if entry not in lists]
        for name, entries in (
            *([("deny-from", own)] if own else []),
            *((f"deny-from/{entry}", [entry]) for entry in lists),
        ):
            #
            # With a colon, which no object's name has: a list's name may be
            # anything, and `web` with the list `office-allow` would otherwise
            # share its ACL with the `allow_from` of `web-deny-from-office`.
            #
            acl = _acl_name(proxy.name, name.replace("/", ":"))
            lines.extend(_address_acl(acl, fetch, entries, networks))
            lines.extend(_verdict(f"{host} {acl}", name, proxy.deny_from.mode))
    lines.extend(_access_path_rules(proxy, host))
    rule_conditions = [
        _rule_condition(proxy, rule, index, host, fetch, networks)
        for index, rule in enumerate(proxy.deny_rules)
    ]
    #
    # A query `url_dec` cannot decode leaves the query unread, and a rule on it
    # would never match: each query rule refuses (or logs) such a query itself,
    # on the requests it would otherwise look at - its own path, methods, header
    # and source - and no others (review 26-12-21, P3-7). The rule's ACLs are
    # declared here, ahead of their first use, and not again with the rule.
    #
    # The query is decoded for that once a request, however many rules look at
    # it: a variable says it cannot be, and each guard reads the variable.
    #
    declared: set[int] = set()
    if any(found.query is not None for found in rule_conditions):
        lines.append(
            f"    http-request set-var({QUERY_UNREADABLE}) int(1) if {host} "
            f"{{ query -m found }} !{{ query,url_dec(1) -m found }}"
        )
    for index, rule in enumerate(proxy.deny_rules):
        found = rule_conditions[index]
        if found.query is None:
            continue
        declared.add(index)
        lines.extend(found.lines)
        malformed = f"{{ var({QUERY_UNREADABLE}) -m found }}"
        guard = " ".join(malformed if part == found.query else part for part in found.parts)
        lines.extend(_verdict(guard, "query-chars", rule.mode, status=400, reads_request=True))
    exempt_source = exempt_forwarded = ""
    if proxy.blocks_on_match:
        exempt, exempt_source, exempt_forwarded = _block_exempt(proxy, networks, forwarded=trusted)
        lines.extend(exempt)
    denied = proxy.deny_paths
    if denied is not None:
        acl = _acl_name(proxy.name, "deny-paths")
        for path in denied.paths:
            lines += [
                f"    acl {acl} {ACCESS_PATH} -m str {path.lower()}",
                f"    acl {acl} {ACCESS_PATH} -m beg {path.lower()}/",
            ]
        #
        # Prefixes match a path or a descendant. Fragments see both forms,
        # since normalisation can remove the very text being sought.
        for name in denied.lists:
            file = f"{MAPS_DIRECTORY}/{map_file_name(name)}"
            if path_lists[name].match == "contains":
                lines.extend(
                    f"    acl {acl} {fetch_path} -m sub -f {file}"
                    for fetch_path in ("path,url_dec,lower", ACCESS_PATH)
                )
            else:
                lines.append(f"    acl {acl} {ACCESS_PATH},concat(/) -m beg -f {file}")
        matched = f"{host} {acl}"
        if denied.mode == "block" and denied.block_for is not None:
            lines.extend(
                _rule_block(
                    proxy,
                    denied.block_for,
                    matched,
                    trusted,
                    exempt_source,
                    exempt_forwarded,
                    reason="paths",
                )
            )
        lines.extend(_verdict(matched, "deny-paths", denied.mode, reads_request=True))
    for index, rule in enumerate(proxy.deny_rules):
        condition = rule_conditions[index].parts
        if index not in declared:
            lines.extend(rule_conditions[index].lines)
        if rule.mode == "block" and rule.block_for is not None:
            lines.extend(
                _rule_block(
                    proxy,
                    rule.block_for,
                    " ".join(condition),
                    trusted,
                    exempt_source,
                    exempt_forwarded,
                )
            )
        lines.extend(
            _verdict(
                " ".join(condition),
                rule.name,
                rule.mode,
                reads_request=rule.path_match == "contains" or rule.query_contains is not None,
            )
        )
    if proxy.max_request_body is not None:
        #
        # `req.body_size` is the declared length, or what has arrived of a
        # chunked body - measured in 3.4.6: it holds every declared length and
        # a chunked body that fits in the buffer, and nothing longer (B227).
        # The longer chunked request is let through and marked, so the WAF
        # page shows whether it happens before anyone refuses it.
        #
        size = f"{{ req.body_size gt {proxy.max_request_body} }}"
        lines += [
            f"    http-request set-var(txn.rule) str(body-limit:deny) if {host} {size}",
            f"    http-request deny deny_status 413 if {host} {size}",
            f"    http-request set-var(txn.rule) str(body-unbounded:log) if {host} "
            f"{{ req.hdr(transfer-encoding) -m found }} !{{ req.hdr(content-length) -m found }} "
            f"!{{ var(txn.rule) -m found }}",
        ]
    for fetch, maximum in (("path", proxy.max_path_length), ("query", proxy.max_query_length)):
        if maximum is not None:
            too_long = f"{host} {{ {fetch},length gt {maximum} }}"
            lines.extend(
                _verdict(too_long, f"{fetch}-length", "deny", status=414, reads_request=True)
            )
    lines.extend(_path_limit_rules(proxy, host, trusted))
    return lines


def _limit_path_acl(acl: str, path: str, match: str) -> list[str]:
    """A path condition as the access rules write one; nothing for every path."""

    if path_is_every_path(path, match):
        return []
    rest = "-m str" if match == "exact" else "-m beg"
    return [
        f"    acl {acl} {ACCESS_PATH} -m str {path.lower()}",
        f"    acl {acl} {ACCESS_PATH} {rest} {path.lower()}/",
    ]


def most_specific_first(limits: Sequence[PathLimit]) -> list[tuple[int, PathLimit]]:
    """The limits with their places in the list, in the order they are tried (B520).

    An exact path before a prefix, a longer path before a shorter one, so the
    first that holds is the most specific and the list's own order means
    nothing.
    """

    return sorted(
        enumerate(limits),
        key=lambda item: (item[1].path_match != "exact", -len(item[1].path), item[1].path.lower()),
    )


def _path_limit_rules(proxy: Proxy, host: str, trusted: bool) -> list[str]:
    """The object's path limits: the one that holds, its count, and its 429 (B517, 11; B520).

    The most specific limit that holds is chosen once, by its place in the
    list, and only that one counts the request: `/api/login` under a limit of
    its own is not also counted under `/api`. Counted on the sixth slot in the
    limit's own table, keyed on the visitor as the rate limit is - the last
    forwarded address behind a trusted proxy, never the proxy. The request is
    still the object's, so its rate limit counts it too.

    In the shared frontend, after the access rules: a refused request is not
    counted, and none of this can be reached before the host says the request
    is this object's.
    """

    if not proxy.path_limits:
        return []
    chosen = "txn.path_limit"
    lines: list[str] = []
    for index, limit in most_specific_first(proxy.path_limits):
        acl = _acl_name(proxy.name, f"limit{index}-path")
        paths = _limit_path_acl(acl, limit.path, limit.path_match)
        lines += paths
        held = f" {acl}" if paths else ""
        lines.append(
            f"    http-request set-var({chosen}) int({index}) "
            f"if {host}{held} !{{ var({chosen}) -m found }}"
        )
    track = f"    http-request track-sc{PATH_LIMIT_COUNTER}"
    for index, limit in enumerate(proxy.path_limits):
        table = path_limit_table(proxy.name, index)
        this = f"{host} {{ var({chosen}) -m int {index} }}"
        if trusted:
            lines += [
                f"{track} req.hdr_ip(X-Forwarded-For,-1) table {table} if {this} {TRUSTED_ACL}",
                f"{track} src table {table} if {this} !{TRUSTED_ACL}",
            ]
        else:
            lines.append(f"{track} src table {table} if {this}")
        lines.append(
            f"    http-request deny deny_status 429 "
            f"if {this} {{ sc_http_req_rate({PATH_LIMIT_COUNTER}) gt {limit.max_requests} }}"
        )
    return lines


def _waf_large_body(proxy: Proxy, waf: Waf) -> tuple[list[str], str | None]:
    """The `large_bodies` paths as an ACL: its lines and its name.

    None when there are none, and an empty name when one is `/`, which is
    every path. Matched on the path decoded and with its slashes merged, as
    the access rules are.
    """

    if not waf.large_bodies:
        return [], None
    if "/" in waf.large_bodies:
        return [], ""
    acl = _acl_name(proxy.name, "large-body")
    lines = []
    for path in waf.large_bodies:
        lines += [
            f"    acl {acl} {ACCESS_PATH_EXPRESSION} -m str {path.lower()}",
            f"    acl {acl} {ACCESS_PATH_EXPRESSION} -m beg {path.lower()}/",
        ]
    #
    # Not for a path with a dot segment in it (B335): `/upload/../admin` reads
    # as under `/upload` here and as `/admin` to a backend that resolves it,
    # which would carry a body inspected in part past the path that expects
    # one. Such a path is held to the limit every other path is.
    #
    lines.append(f"    acl {acl}-dots path,url_dec -m reg {DOT_SEGMENT}")
    return lines, acl


def _waf_body_rules(waf: Waf, host: str, large: str | None) -> list[str]:
    """A body the engine could not read to its end (review 2026-10-04 F1, B243).

    The engine gets what HAProxy's buffer holds after `wait-for-body` - about
    15 kB of a 16 kB buffer - and an attack after that much padding passed
    `block` uninspected (measured). `block` refuses it with 413, `log` marks
    it; `large_bodies` (`large`) are the paths that expect it, where it is let
    through with what fitted inspected.
    """

    if large == "":
        return []
    conditions = (
        [f"{host} {WAF_BODY_SHORT} !{large}", f"{host} {WAF_BODY_SHORT} {large}-dots"]
        if large
        else [f"{host} {WAF_BODY_SHORT}"]
    )
    lines: list[str] = []
    for condition in conditions:
        if waf.refusing:
            lines += _refusal(condition, "waf-body", 413)
        else:
            lines += _verdict(condition, "waf-body", "log")
    return lines


#
# `req.body_size` is the declared length, or what has been parsed of a
# chunked body, and `req.body_len` what the buffer holds (`txn.waf_body`); the
# difference is above zero exactly when the body did not fit, with a length
# and chunked alike (measured in 3.4.6). A body that arrives too slowly is
# answered 408 by `wait-for-body` and never gets here.
#
WAF_BODY_SHORT = "{ req.body_size,sub(txn.waf_body) gt 0 }"


def _waf_judged(
    proxy: Proxy, waf: Waf, networks: Mapping[str, Sequence[str]], host: str, trusted: bool
) -> tuple[list[str], list[tuple[str, Waf]]]:
    """Whose requests are decided on by which settings: the condition's lines, and each with its own.

    One entry, the object's, unless `log_only_from` spares somebody. Theirs are
    then decided on exactly as on an object that only logs, so everything `log`
    means holds for them: a match, a body cut short, an engine that does not
    answer. The engines are asked once either way and know nothing of it.

    Behind a trusted proxy, a request with no address to go by is nobody's here
    and is refused as any other (`_client_rules`).
    """

    if not waf.sparing:
        return [], [(host, waf)]
    acl = _acl_name(proxy.name, "waf-log-only")
    spared = replace(
        waf,
        mode="log" if waf.mode == "block" else waf.mode,
        virtual_patching="log" if waf.virtual_patching == "block" else waf.virtual_patching,
    )
    return (
        _address_acl(acl, _client_fetch(trusted), waf.sparing, networks),
        [(f"{host} !{acl}", waf), (f"{host} {acl}", spared)],
    )


def _waf_rules(
    proxy: Proxy, networks: Mapping[str, Sequence[str]], host: str, trusted: bool
) -> list[str]:
    """Ask each engine the object uses about the request, then decide on its answer (B232).

    After the access rules, so what they refuse never costs an inspection,
    and before routing. The body is waited for - up to a second, and up to
    the buffer - so the engine reads a form as well as a query. An engine
    always judges as if it blocked; whether its verdict refuses is `mode` (or
    `virtual_patching`), here, so changing it changes HAProxy's configuration
    and nothing else.

    Virtual patching first: it costs a fraction of what the rule set does, and
    a request it refuses is named by the vulnerability it was for.
    """

    waf = proxy.waf
    if waf is None or not (waf.inspecting or waf.patching):
        return []
    acl_lines, large = _waf_large_body(proxy, waf)
    spared, judged = _waf_judged(proxy, waf, networks, host, trusted)
    lines = [
        *spared,
        f"    http-request wait-for-body time 1s if {host}",
        f"    http-request set-var(txn.waf_body) req.body_len if {host}",
        *acl_lines,
        #
        # Only HAProxy says a body was cut (WAF_BODY_CUT): whatever the
        # client sent under that name is gone before the engine is asked.
        #
        f"    http-request del-header {WAF_BODY_CUT} if {host}",
    ]
    if large is not None:
        marked = f"{host} {WAF_BODY_SHORT}" + (f" {large}" if large else "")
        lines.append(f"    http-request set-header {WAF_BODY_CUT} 1 if {marked}")
    if waf.patching:
        lines += _vpatch_rules(proxy.name, host, judged)
    observe: list[str] = []
    if waf.inspecting:
        found, observe = _crs_rules(proxy.name, waf, host, judged)
        lines += found
    if large is not None:
        lines.append(f"    http-request del-header {WAF_BODY_CUT} if {host}")
    #
    # After the engines' answers: a record whose engine did not answer says so
    # first, a refused body names itself whatever was logged before, and what
    # only the observed level found comes last.
    #
    for whose, settings in judged:
        lines += _waf_body_rules(settings, whose, large)
    return [*lines, *observe]


def _waf_client_left(engine: str) -> str:
    """The client left before `engine` answered: HAProxy's own code, read as its number."""

    return f"{{ var(txn.{engine}.error),lower,add(0) -m int {SPOE_INTERRUPT} }}"


def _vpatch_rules(name: str, host: str, judged: Sequence[tuple[str, Waf]]) -> list[str]:
    """Virtual patching's part of `_waf_rules` (B628): the question, then the decision."""

    lines = [
        f"    http-request set-var(txn.vpatch.app) str({name}) if {host}",
        #
        # `v` where the rule set's has its level: the ID is all the engine's
        # log says about whose request a match was, and which engine found it.
        #
        f'    http-request set-var-fmt(txn.vpatch.request) "{name}.v.%[uuid]" if {host}',
        f"    http-request send-spoe-group {VPATCH_SPOE_ENGINE} {VPATCH_SPOE_GROUP} if {host}",
    ]
    for whose, waf in judged:
        lines += _vpatch_decision(waf, whose)
    return lines


def _vpatch_decision(waf: Waf, host: str) -> list[str]:
    """What virtual patching's answer means for the requests `host` covers.

    `on_engine_error` is one choice for both engines, and it is about a
    request nothing judged. Where the rule set blocks as well, a request
    virtual patching did not answer for is still judged by it, so it goes on:
    logged as unanswered, and refused only if the rule set refuses it or does
    not answer either.

    A client that left is refused by closing the connection, as `_crs_decision`
    explains.
    """

    blocks = waf.virtual_patching == "block"
    failed = "{ var(txn.vpatch.error) -m found }"
    left = _waf_client_left(VPATCH_SPOE_ENGINE)
    lines = _verdict(
        f"{host} {{ var(txn.vpatch.action) -m str deny }}", "vpatch", "deny" if blocks else "log"
    )
    if blocks:
        lines += [
            f"    http-request set-var(txn.rule) str({WAF_INTERRUPTED}:deny) if {host} {left}",
            f"    http-request reject if {host} {left}",
        ]
    else:
        lines += _verdict(f"{host} {left}", WAF_INTERRUPTED, "log")
    refuses = blocks and waf.on_engine_error == "deny" and waf.mode != "block"
    lines += _verdict(
        f"{host} {failed}", VPATCH_UNANSWERED, "deny" if refuses else "log", status=503
    )
    return lines


def _crs_rules(
    name: str, waf: Waf, host: str, judged: Sequence[tuple[str, Waf]]
) -> tuple[list[str], list[str]]:
    """The rule set's part of `_waf_rules`, and what goes last of all: the observed level's name."""

    lines = [
        f"    http-request set-var(txn.coraza.app) str({name}) if {host}",
        #
        # The engine takes this as its transaction ID, puts it on every rule it
        # logs and hands it back as txn.coraza.id - and its log names no
        # object, so the ID does (B234; measured 26-10-03, Coraza SPOA v0.9.0).
        # It names the blocking level too, as it was for this request: a match
        # of a rule above it was observed, not counted (B557), and stays so
        # after the level is raised.
        #
        f'    http-request set-var-fmt(txn.coraza.request) "{name}.p{waf.paranoia}.%[uuid]"'
        f" if {host}",
        f"    http-request send-spoe-group {WAF_SPOE_ENGINE} {WAF_SPOE_GROUP} if {host}",
    ]
    for whose, settings in judged:
        lines += _crs_decision(settings, whose)
    observe: list[str] = []
    if waf.observe is not None:
        #
        # A request only the observed level found something in (B557): the
        # rules above the blocking level add nothing to the score the verdict
        # reads, so it is let through with a score of 0 and the rules named.
        # The record says so, which is how the WAF page counts and lists it.
        # Last of all, so a name that says something was refused or cut
        # (`waf-body:log` included) is never taken over by one that refused
        # nothing (review 2026-12-06 R01).
        #
        observe = [
            f"    http-request set-var(txn.rule) str({WAF_OBSERVED}) if {host} "
            "!{ var(txn.rule) -m found } { var(txn.coraza.rule_ids) -m len gt 0 } "
            "{ var(txn.coraza.anomaly_score) -m int 0 }"
        ]
    return lines, observe


def _crs_decision(waf: Waf, host: str) -> list[str]:
    """What the rule set's answer means for the requests `host` covers."""

    verdict = "{ var(txn.coraza.action) -m str deny }"
    failed = "{ var(txn.coraza.error) -m found }"
    lines = _verdict(f"{host} {verdict}", "crs", "deny" if waf.mode == "block" else "log")
    #
    # The client left before the engine answered (measured 26-11-01): one hour of
    # a photo app behind the WAF logged 477 requests as 503 `waf-engine:deny`
    # with `waf_error` 4, the engine silent in its own log. 4 is not an engine
    # fault: in HAProxy 3.4's SPOE (`spoe_context_error`, flt_spoe.c) it is
    # INTERRUPT, set when the client's side of the stream is gone while the
    # answer is pending - a browser cancelling a thumbnail it no longer
    # needs. Nobody receives that 503, yet it read as an engine outage in the
    # traffic log, the 5xx filter and every receiver. The name says which, as
    # `dynamic-block/<reason>` does, and keeps the prefix `waf-engine`. The
    # sample is typed boolean (see the traffic log format), so it is turned
    # into its number before it is compared.
    #
    left = _waf_client_left(WAF_SPOE_ENGINE)
    #
    # A client that left is refused by closing the connection, `reject`, and
    # not by the 503: nobody receives that, and it reads as an outage. Not
    # refusing at all is no option (measured 26-11-01, HAProxy 3.4.7): a client
    # that only half-closes its side - it sent the request and shut down writing
    # - still has the request forwarded to the server uninspected, which is a
    # WAF bypass. `reject` stops both a reset and a half-close before a byte
    # reaches the server, and is logged without a status.
    #
    # And in every object that blocks, whatever `on_engine_error` says: that
    # setting is the choice for an engine that fails, and code 4 is not the
    # engine failing but the client choosing, with a healthy engine (measured
    # 26-11-01 with the real engine and CRS, `mode: block` + `allow`: 11 and 15
    # of 20 SQLi/XSS requests reached the server when the client half-closed
    # right after sending; 0 of 20 once refused). Only a log-only object lets
    # it through, since it refuses nothing at all.
    #
    # `on_engine_error` is a blocking object's choice (review 26-12-12, A4,
    # B587): an object that only logs refuses nothing when the engine answers,
    # so a 503 when it does not - a restart, the memory limit - took a site
    # down for a control that was not yet on. The stored value stays, and is
    # used again once the object blocks; the form greys it meanwhile.
    #
    refuse_left = waf.mode == "block"
    if waf.mode == "block" and waf.on_engine_error == "deny":
        #
        # The more specific name is set last, so it wins over the general one.
        # Every other failure keeps the 503.
        #
        lines += [
            f"    http-request set-var(txn.rule) str(waf-engine:deny) if {host} {failed}",
            f"    http-request set-var(txn.rule) str({WAF_INTERRUPTED}:deny) if {host} {left}",
            f"    http-request reject if {host} {left}",
            f"    http-request deny deny_status 503 if {host} {failed}",
        ]
    else:
        #
        # A logged name keeps the first one set, so the specific one comes first.
        # A blocking object refuses the client that left before the engine
        # fault is logged; `allow` then covers the engine's own faults only.
        #
        if refuse_left:
            lines += [
                f"    http-request set-var(txn.rule) str({WAF_INTERRUPTED}:deny) if {host} {left}",
                f"    http-request reject if {host} {left}",
            ]
        else:
            lines += _verdict(f"{host} {left}", WAF_INTERRUPTED, "log")
        lines += _verdict(f"{host} {failed}", "waf-engine", "log")
    return lines


#
# What a message to a visitor is sent as. Without the charset a browser guesses,
# and reads `å` as two other letters.
#
MESSAGE_TYPE = '"text/plain; charset=utf-8"'


def _message(proxy: Proxy, message: str) -> str:
    """One object's message with the site's name filled in.

    The first hostname, where an object claims several. They are aliases for
    one site, and a message listing all of them would read as a directory
    rather than as a sentence; the first is the one the object leads with.

    Substituted here rather than at request time on purpose - see `URL_PLACEHOLDER`.
    A hostname has already been held to `HOSTNAME`, so nothing that could
    change where the configuration line ends can arrive through it.

    The escape is the other half of the model letting a message carry `$`. The
    line is written in double quotes, where HAProxy would expand `$HOME` into
    a value from the node's environment; a backslash before it is a literal
    dollar there, measured on 3.4.4 on this machine. Quotes and backslashes never reach
    here - the model refuses them - so there is nothing else to escape and
    nothing that could already be escaped.
    """

    #
    # An exact name when the object has one: a subdomain's `*` is no address.
    #
    shown = next((name for name in proxy.hostnames if not is_wildcard(name)), proxy.hostnames[0])
    filled = message.replace(URL_PLACEHOLDER, shown)
    return filled.replace("$", "\\$")


def _maintenance_rule(
    proxy: Proxy, networks: Mapping[str, Sequence[str]], host: str, trusted: bool
) -> list[str]:
    """The answer while an object is deliberately out of service.

    Written before this object's `use_backend` lines rather than instead of
    them. `http-request return` ends the transaction, so nothing below it is
    reached for these names - and leaving the routing in place means turning
    maintenance off changes one rule instead of regenerating the object's whole
    contribution, and the pools stay routed to and therefore stay checked.

    Conditional on the host, which is what makes it safe here at all: an
    unconditional `http-request` rule in a shared frontend would answer for
    every object on the address, which is why the unknown-name answer is a
    backend and this one is not.

    `no-store` because the page is a temporary truth. A browser that cached a
    503 would keep showing it after the site came back, and the visitor would
    have no way to tell.

    `let_through` narrows this rule and no other: the access rules and the WAF
    are written above it and have answered already, so an address let through
    here and missing from `allow_from` is refused as before.
    """

    if proxy.maintenance is None:
        return []
    lines: list[str] = []
    if proxy.maintenance.let_through:
        acl = _acl_name(proxy.name, "let-through")
        lines = _address_acl(acl, _client_fetch(trusted), proxy.maintenance.let_through, networks)
        host = f"{host} !{acl}"
    return [
        *lines,
        f"    http-request return status 503 content-type {MESSAGE_TYPE} "
        f'string "{_message(proxy, proxy.maintenance.message)}" '
        f'hdr cache-control "no-store" if {host}',
    ]


def _host_acl(proxy: Proxy, taken: Sequence[str] = (), kind: str = "host") -> list[str]:
    """Which requests belong to this object at all.

    The Host header is lowercased and its port removed before comparison. A
    client is free to send `Shop.Example.com:80`, and a rule that only matched
    the spelling in the object would work until the day something sent the
    other one.

    A subdomain (B278) is a regular expression for one label, and `taken` the
    exact names other objects on the listener claim under it: they are their
    objects', and this one's rules - access, blocking, the WAF - must not reach
    them. Written as a second ACL the condition excludes (`_host_condition`),
    so an exact name wins wherever it stands in the file.

    `kind` names the ACLs, so the same names can be declared again where a
    rule must come before the object's own block (`_hsts_rules`).
    """

    acl = _acl_name(proxy.name, kind)
    lines = [
        f"    acl {acl} req.hdr(host),field(1,:),lower -m reg {wildcard_expression(hostname)}"
        if is_wildcard(hostname)
        else f"    acl {acl} req.hdr(host),field(1,:),lower -m str {hostname}"
        for hostname in proxy.hostnames
    ]
    if taken:
        other = _acl_name(proxy.name, f"{kind}-taken")
        lines += [f"    acl {other} req.hdr(host),field(1,:),lower -m str {name}" for name in taken]
    return lines


def _host_condition(proxy: Proxy, taken: Sequence[str], kind: str = "host") -> str:
    """The condition every rule of the object starts with: its names, less the taken ones."""

    host = _acl_name(proxy.name, kind)
    return f"{host} !{_acl_name(proxy.name, f'{kind}-taken')}" if taken else host


HSTS_VARIABLE = "txn.hsts"


def _hsts_rules(members: Sequence[tuple[Vip, Proxy, str]], protocol: str) -> list[str]:
    """The Strict-Transport-Security header, on every answer for the object's names.

    Not as a server-answer rule in the backend: an answer HAProxy makes itself
    - a refusal, a rate limit, a redirect, the maintenance page, a 503 with no
    server up - never passes the backend's `http-response` rules, so it went
    without the header (measured on 3.4.7, review 2026-10-24). An
    `http-after-response` rule reaches every answer, but at response time a
    frontend cannot read the request's Host header any more. So the request
    phase records the object's value in a transaction variable, and one rule
    sets the header from it.

    Written at the top of the frontend, before the listener's own refusals, so
    those carry it too; HAProxy wants an ACL declared before a rule names it,
    hence the object's names declared here under their own ACL names.
    """

    if protocol != "https":
        return []
    listening = [proxy for _, proxy, _ in members]
    lines: list[str] = []
    for _, proxy, role in members:
        hsts = proxy.listen.hsts
        if role != "serve" or hsts is None:
            continue
        taken = _taken_names(proxy, listening)
        lines.extend(_host_acl(proxy, taken, "hsts"))
        condition = _host_condition(proxy, taken, "hsts")
        lines.append(
            f'    http-request set-var({HSTS_VARIABLE}) str("{_hsts_value(hsts)}") if {condition}'
        )
    if lines:
        lines.append(
            f"    http-after-response set-header Strict-Transport-Security "
            f"%[var({HSTS_VARIABLE})] if {{ var({HSTS_VARIABLE}) -m found }}"
        )
    return lines


def _taken_names(proxy: Proxy, members: Sequence[Proxy]) -> tuple[str, ...]:
    """The exact names other objects on this listener claim under this one's subdomain (B278)."""

    patterns = [hostname for hostname in proxy.hostnames if is_wildcard(hostname)]
    if not patterns:
        return ()
    return tuple(
        sorted(
            {
                hostname
                for member in members
                if member.name != proxy.name
                for hostname in member.hostnames
                if not is_wildcard(hostname)
                and any(wildcard_matches(pattern, hostname) for pattern in patterns)
            }
        )
    )


def _path_acl(proxy: Proxy, route: Route, index: int) -> tuple[str, list[str]]:
    """One route's path condition, in the semantics `route_match` freezes.

    A prefix becomes two lines with the same ACL name, which HAProxy reads as
    an OR: the prefix exactly, or the prefix followed by a separator. That pair
    is the segment boundary - it is why `/api` does not match `/apix` - and it
    is a rule about where a path may end rather than about how it starts.

    An exact route also accepts its own trailing slash, because the frozen
    semantics say `/health` and `/health/` are one route.
    """

    acl = _acl_name(proxy.name, f"path{index}")
    if route.match == "exact":
        return acl, [
            f"    acl {acl} path -m str {route.path}",
            f"    acl {acl} path -m str {route.path}/",
        ]
    return acl, [
        f"    acl {acl} path -m str {route.path}",
        f"    acl {acl} path -m beg {route.path}/",
    ]


def _rewrite_rule(route: Route, mark: int) -> list[str]:
    """What the backend is given, when it is not what arrived.

    Written in the backend, and that placement is not a style choice. HAProxy
    evaluates `http-request` rules before `use_backend`, so a rewrite in the
    frontend changes the path that the routing decision is then made on: a
    request for `/api/orders` becomes `/v2/orders`, no longer matches the ACL
    that was about to send it to the API pool, and quietly falls through to
    whatever matches last. Measured on this machine with HAProxy 3.4.4 on
    2026-08-31 - it does not fail, it routes to the wrong place.

    Rules inside a backend run after the backend has been chosen, which is
    exactly when a path may be rewritten.

    The pattern accepts the prefix with or without its trailing slash and
    always produces a path starting with `/`, which is the same result
    `route_match.rewrite` computes - the tests hold the two against each other.

    Only for the route the frontend chose: its mark (`_route_mark`) is the
    condition, so several routes to one pool rewrite each their own way
    (B585). The path is no condition here - an earlier rewrite may have
    changed it.
    """

    strip = route.strip_prefix
    #
    # The match is a regular expression and the replacement a log-format
    # string: `/c++` matched `/c` and one or more `c`s, and an `add_prefix`
    # holding `%20` was refused by HAProxy as a format alias (1A-7).
    #
    add = (route.add_prefix or "").replace("%", "%%")
    if strip is None and not add:
        return []
    chosen = f" if {{ var({ROUTE_MARK}) -m int {mark} }}"
    if strip is None:
        return [f"    http-request replace-path (.*) {add}\\1{chosen}"]
    if add and (route.path == strip or route.path.startswith(strip + "/")):
        #
        # What is left after a whole segment is empty or starts with `/`, and
        # is put after the new prefix as it is: `/api` to `/v2`, without a
        # slash the client never sent (B583). An unmatched group is empty.
        #
        return [f"    http-request replace-path ^{_regex_literal(strip)}(/.*)?$ {add}\\1{chosen}"]
    return [f"    http-request replace-path ^{_regex_literal(strip)}/?(.*) {add}/\\1{chosen}"]


#
# The route the frontend chose for a request, by its place in `order_routes`,
# for the pool's rewrite to ask (B585).
#
ROUTE_MARK = "txn.route"


def _marks_routes(proxy: Proxy) -> bool:
    """Whether the object's routes are marked: only when one of them rewrites."""

    return any(
        route.backend is not None and (route.strip_prefix is not None or route.add_prefix)
        for route in proxy.routes
    )


def _fallback_name(vip: Vip, protocol: str) -> str:
    return f"{PREFIX}-{vip.name}-{protocol}-unknown"


def _fallback(vip: Vip, protocol: str, unknown_host: UnknownHost) -> list[str]:
    """The answer for a name no object claims.

    A backend rather than a rule in the frontend, because `http-request` rules
    run before `use_backend` and an unconditional one there would answer every
    request, claimed name or not. A `default_backend` is reached only when no
    rule matched, which is exactly the question being answered.
    """

    name = _fallback_name(vip, protocol)
    lines = ["", f"backend {name}", f"    guid {_own_backend_guid(name)}", "    mode http"]
    if unknown_host.redirect is not None:
        lines.append(_redirect_location_rule(unknown_host.redirect, "code 301"))
    else:
        lines.append(
            f"    http-request return status {unknown_host.status} "
            f'content-type text/plain string "No site is configured for this name."'
        )
    return lines


def _frontend_rules(
    proxy: Proxy,
    role: str = "serve",
    networks: Mapping[str, Sequence[str]] | None = None,
    *,
    path_lists: Mapping[str, Patterns],
    tls_names: Mapping[str, TlsGroupNames] | None = None,
    trusted: bool = False,
    taken: Sequence[str] = (),
    challenge: bool = False,
) -> tuple[list[str], list[str]]:
    """One object's whole contribution to the shared frontend.

    Returned as its rules and its `use_backend` lines apart: the caller writes
    every object's rules first and the decisions after them, which is the order
    HAProxy runs them in whatever order they are written.

    The routes are written in the order `order_routes` decides, and that order
    is the only thing consulted at runtime: HAProxy takes the first
    `use_backend` whose condition holds. Deciding it here rather than at
    request time is what makes the file a complete description of where traffic
    goes.
    """

    host = _host_condition(proxy, taken)
    lines = ["", f"    # {proxy.name}", *_host_acl(proxy, taken)]

    lines.extend(_client_rules(proxy, host, trusted))
    allow = _allow_rules(proxy, networks or {}, host, trusted)
    lines.extend(allow)

    if role == "redirect":
        #
        # The whole of this object's presence on port 80: everything that
        # arrives for one of its names is told to come back over TLS, and
        # nothing is served in cleartext, not even a path.
        #
        #
        # Not the challenge path: the certificate authority asks for it over
        # http, and the frontend sends it to the manager (PL17).
        #
        exempt = f" !{ACME_CONDITION}" if challenge else ""
        return [*lines, f"    redirect scheme https code 301 if {host}{exempt}"], []

    lines.extend(_tls_sni_guard(proxy, host, tls_names or {}))

    lines.extend(_access_rules(proxy, networks or {}, host, trusted, path_lists))

    lines.extend(_waf_rules(proxy, networks or {}, host, trusted))

    lines.extend(_maintenance_rule(proxy, networks or {}, host, trusted))

    decisions: list[str] = []
    marked = _marks_routes(proxy)
    for index, route in enumerate(order_routes(proxy.routes)):
        backend = backend_name(proxy, _destination(proxy, route))
        if route.path == "/" and route.match == "prefix":
            #
            # The root prefix matches every path, so a path condition would be
            # a rule that is always true. The host condition alone is both
            # shorter and honest about what is being decided.
            #
            condition = host
        else:
            acl, acl_lines = _path_acl(proxy, route, index)
            lines.extend(acl_lines)
            condition = f"{host} {acl}"
        if marked:
            #
            # The same condition as the decision's, in the same order, and the
            # first that holds wins as it does there: every `http-request` rule
            # runs, so a later one may not overwrite the mark. Every route is
            # marked, redirects too, so the mark is always the route chosen.
            #
            lines.append(
                f"    http-request set-var({ROUTE_MARK}) int({index}) "
                f"if {condition} !{{ var({ROUTE_MARK}) -m found }}"
            )
        decisions.append(f"    use_backend {backend} if {condition}")

    return lines, decisions


class TlsGroupNames(NamedTuple):
    """The SNI names a connection under one TLS policy may have asked for."""

    allowed: tuple[str, ...]
    #
    # Exact names under one of the group's subdomains that objects of another
    # policy hold: a connection for one was made on their terms.
    #
    taken: tuple[str, ...]


def _tls_group_names(
    members: Sequence[tuple[Vip, Proxy, str]], protocol: str
) -> dict[str, TlsGroupNames]:
    """Build each policy's allowed SNI names once for this frontend."""

    if protocol != "https":
        return {}
    served = [(vip, member) for vip, member, role in members if role == "serve"]
    policies: dict[str | None, set[str]] = {}
    for vip, member in served:
        policies.setdefault(member.listen.tls_policy or vip.tls_policy, set()).update(
            member.hostnames
        )
        #
        # The listener's first certificate answers a client that names nothing,
        # or a name no object has, on the VIP's terms - a policy in use here
        # even when every object has its own (review 26-12-23, R41).
        #
        if not vip.strict_sni:
            policies.setdefault(vip.tls_policy, set())
    if len(policies) < 2:
        return {}
    allowed = {
        policy: TlsGroupNames(
            tuple(sorted(names)),
            tuple(
                sorted(
                    other
                    for group, others in policies.items()
                    if group != policy
                    for other in others
                    if not is_wildcard(other) and answers_for(names, other)
                )
            ),
        )
        for policy, names in policies.items()
    }
    return {
        member.name: allowed[member.listen.tls_policy or vip.tls_policy] for vip, member in served
    }


def _tls_sni_guard(
    proxy: Proxy, host_acl: str, tls_names: Mapping[str, TlsGroupNames]
) -> list[str]:
    """Do not route an HTTP site over another policy group's TLS connection."""

    allowed = tls_names.get(proxy.name)
    if proxy.listen.protocol != "https" or allowed is None:
        return []
    sni_acl = _acl_name(proxy.name, "tls-sni")
    names = allowed.allowed
    exact = [name for name in names if not is_wildcard(name)]
    #
    # A subdomain in the group is matched as the Host header is (B278).
    #
    lines = _value_lines(f"    acl {sni_acl} ssl_fc_sni,lower -m str", exact)
    lines += [
        f"    acl {sni_acl} ssl_fc_sni,lower -m reg {wildcard_expression(name)}"
        for name in names
        if is_wildcard(name)
    ]
    lines.append(f"    http-request deny deny_status 421 if {host_acl} !{sni_acl}")
    if allowed.taken:
        #
        # The same split the certificate list makes: an exact name's line wins
        # over the subdomain's, so it is not this group's (review 26-12-23, R42).
        #
        taken = _acl_name(proxy.name, "tls-sni-taken")
        lines += _value_lines(f"    acl {taken} ssl_fc_sni,lower -m str", allowed.taken)
        lines.append(f"    http-request deny deny_status 421 if {host_acl} {taken}")
    return lines


def _destination(proxy: Proxy, route: Route) -> str:
    """The backend name a route sends to, whether it is a pool or an answer.

    A redirect's name is derived from its path (`redirect_suffixes`) rather
    than from where it sits in the list. Adding a route above it then moves no
    name, and therefore no GUID and no counter - the same reason a server is
    identified by its address instead of its position.
    """

    if route.backend is not None:
        return route.backend
    redirect = route.redirect
    if redirect is None:
        #
        # The model refuses a route that sets neither, so reaching this means
        # the two layers have drifted. Said as a refusal rather than as an
        # assertion, so it survives the day somebody runs with -O.
        #
        raise GeneratorError(f"a route sends nowhere: {route.path}")
    return redirect_suffixes(proxy)[(route.path, route.match)]


def _redirect_backends(proxy: Proxy) -> list[str]:
    lines: list[str] = []
    for route in order_routes(proxy.routes):
        if route.redirect is None:
            continue
        name = _destination(proxy, route)
        lines += [
            "",
            f"backend {backend_name(proxy, name)}",
            f"    guid {backend_guid(proxy.name, name)}",
            "    mode http",
            #
            # Written in single quotes: a redirect location is a log-format
            # string, so `%` has to be doubled, and HAProxy expands `$NAME`
            # inside double quotes but not inside single ones. Both measured on
            # 3.4.4 on this machine.
            #
            *_redirect_rules(route),
        ]
    return lines


def _object_file(
    proxy: Proxy,
    source: str | None,
    resolvers: str | None,
    trusted_proxies: Sequence[str] = (),
    peers: str | None = None,
    networks: Mapping[str, Sequence[str]] | None = None,
) -> str:
    rewrites = _rewrites_per_backend(proxy)
    body: list[str] = []
    names = sorted(proxy.backends)
    for name in names:
        body.extend(
            _backend(
                proxy,
                proxy.backends[name],
                rewrites[name],
                source,
                resolvers,
                _counter_lines(proxy, name, names[0], trusted_proxies, peers, networks or {}),
            )
        )
    body.extend(_redirect_backends(proxy))
    body.extend(_block_tables(proxy, peers))
    body.extend(_path_limit_tables(proxy, peers))
    body.extend(_added_sections(proxy, source))
    return _lines(HEADER, ["#", f"# Object: {proxy.name}", "#"], body)


def _added_sections(proxy: Proxy, source: str | None) -> list[str]:
    """The sections the object's advanced config adds, under their own names (B223).

    Written as they stand, with two lines the generator adds to a backend: its
    identity, like every section here has, and the object's source - a backend
    the text adds is still this object reaching something, and the address it
    reaches it from is the interface's (B215). The identity is the object's and
    the name's, kept apart from the pools' by a separator no pool name can hold.
    """

    if proxy.advanced is None:
        return []
    lines: list[str] = []
    for section in proxy.advanced.placement.sections:
        generated: list[str] = []
        if section.kind == "backend":
            generated.append(f"    guid {backend_guid(proxy.name, f'advanced/{section.name}')}")
            if source is not None:
                generated.append(f"    source {source}")
        lines.extend(advanced_config.section_block(proxy.name, section, generated))
    return lines


def block_tables(proxy_name: str) -> tuple[str, str]:
    """The two tables of an object's dynamic blocking: (counted, blocked) (B271).

    In the generator's own `mgd-` space, which no pool may take, so neither can
    meet a pool's name; `haprion-node-status` knows them by the same shape and
    leaves them out of what it reports as pools.
    """

    return f"{PREFIX}-{proxy_name}-dynblock-rate", f"{PREFIX}-{proxy_name}-dynblock"


def rule_block_table(proxy_name: str, block_for: str) -> str:
    """The table holding the blocks an object's deny rules place for this long (B525).

    Named by the time rather than by the rule's place in the list: a rule
    removed or moved must not hand the blocks it placed to another rule's
    table and time. Rules with one time share a table, whichever way the time
    is written: `60m` and `1h` are the table `ruleblock-60m`. In the
    generator's own `mgd-` space, as the dynamic blocking tables are.
    """

    return f"{PREFIX}-{proxy_name}-ruleblock-{block_minutes(block_for)}m"


def rule_block_times(proxy: Proxy) -> tuple[str, ...]:
    """The times the object's `block` rules hold an address for, shortest first, each once.

    Written in minutes (`1h` is `60m`), so that two spellings of one time are
    one table and the order never depends on the order of a set.
    """

    minutes = {
        block_minutes(rule.block_for) for rule in proxy.deny_rules if rule.block_for is not None
    }
    if proxy.deny_paths is not None and proxy.deny_paths.block_for is not None:
        minutes.add(block_minutes(proxy.deny_paths.block_for))
    return tuple(f"{value}m" for value in sorted(minutes))


def path_limit_table(proxy_name: str, index: int) -> str:
    """The table of an object's path limit by its place in the list (B520).

    In the generator's own `mgd-` space, as the dynamic blocking tables are.
    """

    return f"{PREFIX}-{proxy_name}-pathlimit-{index}"


#
# Every section that holds a table and nothing else: no servers and no
# traffic, so not a pool. `haprion-node-status` knows the same shapes, and a
# test holds the two alike.
#
TABLE_SECTION = re.compile(
    rf"^{PREFIX}-.+-(?:dynblock(?:-rate)?|pathlimit-[0-9]+|ruleblock-[0-9]+[mh])$"
)


def is_table_section(name: str) -> bool:
    """Whether a backend a node reports is one of the generator's table sections."""

    return TABLE_SECTION.fullmatch(name) is not None


def _path_limit_tables(proxy: Proxy, peers: str | None) -> list[str]:
    """One section per path limit, each holding that limit's table (B520).

    A table holds one window - a second `http_req_rate` is ignored with a
    warning, measured on 3.4.8 (26-11-20) - and each limit has its own.
    """

    lines: list[str] = []
    for index, limit in enumerate(proxy.path_limits):
        lines += [
            "",
            f"backend {path_limit_table(proxy.name, index)}",
            _stick_table(limit.window, f"http_req_rate({limit.window})", peers),
        ]
    return lines


def _block_tables(proxy: Proxy, peers: str | None) -> list[str]:
    """The sections holding the object's dynamic blocking tables, or nothing.

    A section holds one table, and the object's first pool holds the rate
    limit's, so each table is a backend of its own with nothing else in it.
    The alternatives were measured on 3.4.6 (26-10-10) and both crash
    `haproxy -c`: tables in a `peers` section with no peer of the node's own,
    and a `disabled` backend holding a table.

    The blocked table's expiry is the block: an entry lives `block_for` after
    the last request that went over the limit, by the node's own timer, and
    `show table` reads the time left from it.
    """

    rules = [
        line
        for block_for in rule_block_times(proxy)
        for line in (
            "",
            f"backend {rule_block_table(proxy.name, block_for)}",
            _stick_table(block_for, "gpc(1),gpt(1)", peers),
        )
    ]
    block = proxy.dynamic_block
    if block is None:
        return rules
    counted, blocked = block_tables(proxy.name)
    window = block.window
    if block.max_new_connections is not None:
        stored = f"conn_rate({window})"
    else:
        #
        # Errors are counted by hand from the servers' answers (`gpc0`, see
        # `_http_block_lines`), not with `http_err_rate`: that counts HAProxy's
        # own refusals too - the block's, the rate limit's 429 - and a blocked
        # address would extend its own block (B424 review, measured on 3.4.7).
        #
        stored = f"http_req_rate({window}),gpc_rate(1,{window})"
    return [
        "",
        f"backend {counted}",
        _stick_table(window, stored, peers),
        "",
        f"backend {blocked}",
        _stick_table(block.block_for, "gpc(1),gpt(1)", peers),
        *rules,
    ]


def _block_exempt(
    proxy: Proxy, networks: Mapping[str, Sequence[str]], *, forwarded: bool
) -> tuple[list[str], str, str]:
    """The exemption ACLs and the conditions that use them: (lines, by source, forwarded).

    One ACL per key: an address behind a trusted proxy is its forwarded one,
    every other address the one it came from. Empty conditions without an
    exemption, so the rules read as if it did not exist.
    """

    if not proxy.never_blocked:
        return [], "", ""
    by_source = _acl_name(proxy.name, "dynblock-exempt")
    lines = _address_acl(by_source, "src", proxy.never_blocked, networks)
    if not forwarded:
        return lines, f" !{by_source}", ""
    by_forwarded = _acl_name(proxy.name, "dynblock-exempt-fwd")
    lines += _address_acl(
        by_forwarded, "req.hdr_ip(X-Forwarded-For,-1)", proxy.never_blocked, networks
    )
    return lines, f" !{by_source}", f" !{by_forwarded}"


def _mark_reasons(reasons: Sequence[tuple[str, str]]) -> list[str]:
    """The rules that store which limit placed the block, on the counter that marks it (B424).

    Only a request that was marked reaches the entry: an address that was not
    tracked (an exempt one, or one under the limits) has no counter there, and
    the action does nothing. The limit written last wins when both were passed,
    so the requests' is written after the errors'.
    """

    return [
        f"    http-request sc-set-gpt(0,{BLOCK_MARK_COUNTER}) {BLOCK_REASON_BY_NAME[reason]} "
        f"if {acl}"
        for reason, acl in reversed(reasons)
    ]


def _block_rule_lines() -> list[str]:
    """The traffic record's rule for a request the block refuses, named by the stored reason.

    `dynamic-block:deny` first, which is what an entry with no reason (the old
    configuration's) keeps; the reason then renames it. All four reasons are
    named whatever the object's limits are now: a limit can be removed while
    blocks it placed live on (the blocked table keeps its entries across a
    reload), and the page names their reason, so the record must too (B424).
    """

    return [
        f"    http-request set-var(txn.rule) str({BLOCK_RULE}) if {{ var(txn.dynblock) -m found }}",
        *(
            f"    http-request set-var(txn.rule) str(dynamic-block/{reason}:deny) "
            f"if {{ var(txn.dynblock) -m int {code} }}"
            for code, reason in BLOCK_REASONS.items()
            #
            # The denied paths place theirs in a rule's table only, never in
            # the dynamic block's (B527), so no object's text changed for them.
            #
            if reason != "paths"
        ),
    ]


def _http_block_lines(
    proxy: Proxy, trusted: bool, networks: Mapping[str, Sequence[str]]
) -> list[str]:
    """An http object's dynamic blocking, as it lands in each of its pools (B271).

    Every request is counted, and one over either limit marks its address in
    the blocked table - or starts its time again if it is already there. A
    marked address is answered with the chosen status for as long as the mark
    lives, and its traffic record says `dynamic-block:deny`, which is what
    tells it apart from a 404 the application gave. The answer is HAProxy's
    own, so it is not one of the errors counted: a block cannot extend itself.
    That held only on paper until B424's review (26-11-01): `http_err_rate`
    counted the refusals too, measured on 3.4.7, and errors are now counted
    from the servers' answers alone.
    Measured on 3.4.6 (26-10-10, `private/ban-prov-20261010/`).

    Written before the rate limit's rules, which would otherwise refuse a
    flood with 429 before it was counted here, and the block would never
    start. An exempt address is neither counted nor answered with a block.
    """

    block = proxy.dynamic_block
    times = rule_block_times(proxy)
    dynamic = block if block is not None and block.max_new_connections is None else None
    if dynamic is None and not times:
        return []
    lines, exempt_source, exempt_forwarded = _block_exempt(proxy, networks, forwarded=trusted)
    if dynamic is not None:
        lines += _dynamic_block_lines(proxy, dynamic, trusted, exempt_source, exempt_forwarded)
    lines += _rule_block_lookups(proxy, times, trusted, exempt_source, exempt_forwarded)
    if dynamic is not None and dynamic.max_errors is not None:
        #
        # An error is a 4xx the server gave. `http-response` does not run for
        # an answer HAProxy gives itself, so neither the block's refusal nor
        # the rate limit's 429 is counted: a block cannot extend itself, and
        # an address just over the rate limit is not blocked for "errors".
        # Nothing is counted for an address that is not tracked (an exempt one).
        #
        lines.append(
            f"    http-response sc-inc-gpc(0,{BLOCK_COUNT_COUNTER}) if {{ status 400:499 }}"
        )
    return lines


def _dynamic_block_lines(
    proxy: Proxy, block: DynamicBlock, trusted: bool, exempt_source: str, exempt_forwarded: str
) -> list[str]:
    """The dynamic block's counting, marking and refusal in a pool (B271, B424)."""

    counted, blocked = block_tables(proxy.name)
    over = _acl_name(proxy.name, "dynblock-over")
    lines: list[str] = []
    #
    # Two lines with one name are one condition, read as an OR - so either
    # limit is enough. Read when a rule asks, after this request was counted.
    #
    reasons: list[tuple[str, str]] = []
    for fetch, limit, reason in (
        (f"sc_http_req_rate({BLOCK_COUNT_COUNTER})", block.max_requests, "requests"),
        (f"sc_gpc_rate(0,{BLOCK_COUNT_COUNTER})", block.max_errors, "errors"),
    ):
        if limit is not None:
            lines.append(f"    acl {over} {fetch} gt {limit}")
            #
            # One name per limit as well, to tell which one it was (B424).
            #
            own = _acl_name(proxy.name, f"dynblock-over-{reason}")
            lines.append(f"    acl {own} {fetch} gt {limit}")
            reasons.append((reason, own))
    count = f"    http-request track-sc{BLOCK_COUNT_COUNTER}"
    mark = f"    http-request track-sc{BLOCK_MARK_COUNTER}"
    forwarded = "req.hdr_ip(X-Forwarded-For,-1)"
    if trusted:
        lines += [
            f"{count} {forwarded} table {counted} if {TRUSTED_ACL}{exempt_forwarded}",
            f"{count} src table {counted} if !{TRUSTED_ACL}{exempt_source}",
            f"{mark} {forwarded} table {blocked} if {TRUSTED_ACL}{exempt_forwarded} {over}",
            f"{mark} src table {blocked} if !{TRUSTED_ACL}{exempt_source} {over}",
            *_mark_reasons(reasons),
            f"    http-request set-var(txn.dynblock) {forwarded},table_gpt(0,{blocked}) "
            f"if {TRUSTED_ACL}{exempt_forwarded} {{ {forwarded},in_table({blocked}) }}",
            f"    http-request set-var(txn.dynblock) src,table_gpt(0,{blocked}) "
            f"if !{TRUSTED_ACL}{exempt_source} {{ src,in_table({blocked}) }}",
        ]
    else:
        condition = f" if{exempt_source}" if exempt_source else ""
        lines += [
            f"{count} src table {counted}{condition}",
            f"{mark} src table {blocked} if{exempt_source} {over}",
            *_mark_reasons(reasons),
            f"    http-request set-var(txn.dynblock) src,table_gpt(0,{blocked}) "
            f"if{exempt_source} {{ src,in_table({blocked}) }}",
        ]
    lines += _block_rule_lines()
    lines.append(
        f"    http-request deny deny_status {block.status} if {{ var(txn.dynblock) -m found }}"
    )
    return lines


#
# What a deny rule's block answers every later request with (B525): the 403 the
# match itself got. The dynamic block's own answer is its setting, and a rule
# block works on an object that has none.
#
RULE_BLOCK_STATUS = 403


def _rule_block_lookups(
    proxy: Proxy,
    times: Sequence[str],
    trusted: bool,
    exempt_source: str,
    exempt_forwarded: str,
) -> list[str]:
    """A pool's refusal of an address a deny rule blocked, from each of the rules' tables (B525).

    Read after the dynamic block, which has answered already where it holds
    the address too. `in_table` takes no counter slot, so the tables cost no
    `tune.stick-counters`. An exempt address is not refused even if a table
    holds it from before it was exempted, as the dynamic block reads its own.
    """

    if not times:
        return []
    forwarded = "req.hdr_ip(X-Forwarded-For,-1)"
    lines: list[str] = []
    for block_for in times:
        table = rule_block_table(proxy.name, block_for)
        if trusted:
            lines += [
                f"    http-request set-var(txn.ruleblock) {forwarded},table_gpt(0,{table}) "
                f"if {TRUSTED_ACL}{exempt_forwarded} {{ {forwarded},in_table({table}) }}",
                f"    http-request set-var(txn.ruleblock) src,table_gpt(0,{table}) "
                f"if !{TRUSTED_ACL}{exempt_source} {{ src,in_table({table}) }}",
            ]
        else:
            lines.append(
                f"    http-request set-var(txn.ruleblock) src,table_gpt(0,{table}) "
                f"if{exempt_source} {{ src,in_table({table}) }}"
            )
    rule = f"dynamic-block/{BLOCK_REASONS[BLOCK_REASON_BY_NAME['rule']]}:deny"
    #
    # A block the denied paths placed says so on the records after it (B527);
    # only where they block, so no other object's text changes.
    #
    paths = (
        [
            f"    http-request set-var(txn.rule) str(dynamic-block/paths:deny) "
            f"if {{ var(txn.ruleblock) -m int {BLOCK_REASON_BY_NAME['paths']} }}"
        ]
        if proxy.deny_paths is not None and proxy.deny_paths.mode == "block"
        else []
    )
    return [
        *lines,
        f"    http-request set-var(txn.rule) str({rule}) if {{ var(txn.ruleblock) -m found }}",
        *paths,
        f"    http-request deny deny_status {RULE_BLOCK_STATUS} "
        f"if {{ var(txn.ruleblock) -m found }}",
    ]


def _tcp_block_lines(proxy: Proxy, networks: Mapping[str, Sequence[str]]) -> list[str]:
    """A tcp object's dynamic blocking, at connection time in its own frontend (B271).

    The same counter and mark as an http object's, on new connections: a
    blocked address has its connection closed before a byte is forwarded.
    Before the rate limit's reject, for the reason `_http_block_lines` gives.
    """

    block = proxy.dynamic_block
    if block is None or block.max_new_connections is None:
        return []
    counted, blocked = block_tables(proxy.name)
    over = _acl_name(proxy.name, "dynblock-over")
    lines, exempt, _ = _block_exempt(proxy, networks, forwarded=False)
    condition = f" if{exempt}" if exempt else ""
    return [
        *lines,
        f"    acl {over} sc_conn_rate({BLOCK_COUNT_COUNTER}) gt {block.max_new_connections}",
        f"    tcp-request connection track-sc{BLOCK_COUNT_COUNTER} src table {counted}{condition}",
        f"    tcp-request connection track-sc{BLOCK_MARK_COUNTER} src table {blocked} "
        f"if{exempt} {over}",
        f"    tcp-request connection sc-set-gpt(0,{BLOCK_MARK_COUNTER}) "
        f"{BLOCK_REASON_BY_NAME['connections']} if{exempt} {over}",
        f"    tcp-request connection reject if{exempt} {{ src,in_table({blocked}) }}",
    ]


def _counter_lines(
    proxy: Proxy,
    backend: str,
    holder: str,
    trusted_proxies: Sequence[str],
    peers: str | None,
    networks: Mapping[str, Sequence[str]],
) -> list[str]:
    """The object's counters in one of its pools: dynamic blocking, then the rate limit.

    The trust ACL is written once per pool, ahead of both: an ACL belongs to
    the section that declares it, and the frontend's copy is invisible here.
    """

    table, rules = _rate_lines(proxy, backend, holder, trusted_proxies, peers)
    blocking = _http_block_lines(proxy, bool(trusted_proxies), networks)
    trust: list[str] = []
    if trusted_proxies and (blocking or rules):
        trust = _value_lines(f"    acl {TRUSTED_ACL} src", sorted(trusted_proxies))
    return [*table, *trust, *blocking, *rules]


def _rate_lines(
    proxy: Proxy,
    backend: str,
    holder: str,
    trusted_proxies: Sequence[str],
    peers: str | None = None,
) -> tuple[list[str], list[str]]:
    """The object's own rate limit, as it lands in one of its backends.

    One table for the whole object, kept in its first pool, and every pool
    counting into it - so a limit of a hundred is a hundred across all of the
    object's paths and not a hundred per path. A section of its own for the
    table would have said the same thing, but HAProxy reports every section
    in `show stat`, and a backend with no servers would turn up on the traffic
    page as a pool of this site that never carries anything. Measured on
    3.4.4 on this machine (2026-09-30): two pools, one table, the third
    request refused whichever path it asked for.

    The counter is the second slot, `sc1`. The first is the cluster's abuse
    brake in the shared frontend, and a slot a stream is already tracking is
    ignored when a later rule tracks it again - so reusing `sc0` here would
    count nothing and refuse nobody.

    Behind a trusted proxy the forwarded address is counted, the last one in
    the header, for the reason `_abuse_rules` gives. The trust ACL is written
    again here because an ACL belongs to the section that declares it; the
    frontend's copy is invisible in a backend.

    A tcp object's limit is not written here: it has no request to refuse, so
    the rule sits in its own frontend and only the table lives in the backend.

    Returned as (the table, the rules), so the trust ACL the rules need can be
    written between them once for every counter in the pool (`_counter_lines`).
    """

    limit = proxy.rate_limit
    if limit is None:
        return [], []
    window = limit.window
    table = backend_name(proxy, holder)
    if limit.max_requests is None:
        if backend != holder:
            return [], []
        return [_stick_table(window, f"conn_rate({window})", peers)], []
    held: list[str] = []
    if backend == holder:
        held.append(_stick_table(window, f"http_req_rate({window})", peers))
    lines: list[str] = []
    track = f"    http-request track-sc{RATE_COUNTER}"
    if trusted_proxies:
        lines += [
            f"{track} req.hdr_ip(X-Forwarded-For,-1) table {table} if {TRUSTED_ACL}",
            f"{track} src table {table} unless {TRUSTED_ACL}",
        ]
    else:
        lines.append(f"{track} src table {table}")
    lines.append(
        f"    http-request deny deny_status 429 "
        f"if {{ sc_http_req_rate({RATE_COUNTER}) gt {limit.max_requests} }}"
    )
    return held, lines


def _rewrites_per_backend(proxy: Proxy) -> dict[str, list[str]]:
    """The path rewrites each pool applies, one per route that rewrites (B585).

    The rewrite has to live in the pool, which does not know which route chose
    it; the frontend's mark says, so each rewrite asks for its own route and
    any number of routes may share a pool, each with its own rewrite or none.
    """

    rewrites: dict[str, list[str]] = {name: [] for name in proxy.backends}
    for index, route in enumerate(order_routes(proxy.routes)):
        if route.backend is not None:
            rewrites[route.backend].extend(_rewrite_rule(route, index))
    return rewrites


def _balance(backend: Backend) -> str:
    """The `balance` line, in the two spellings HAProxy uses for it.

    A header is named inside parentheses and a query parameter after a space -
    verified against 3.4.4 on this machine rather than assumed, since the two
    look interchangeable and are not.
    """

    if backend.balance == "hdr":
        return f"hdr({backend.balance_key})"
    if backend.balance == "url_param":
        return f"url_param {backend.balance_key}"
    return backend.balance


def _header_lines(proxy: Proxy) -> list[str]:
    """The object's own header edits, in the backend where they cannot spread.

    In the backend rather than the frontend for the same reason the rewrites
    are: a frontend is shared between every object on an address, and a rule
    there would need a condition on every line to stay this object's.

    Values are written in single quotes. HAProxy expands `$NAME` inside double
    quotes and not inside single ones, measured on 3.4.4 on this machine, so
    single quoting is what lets a value hold a dollar sign at all. `%` is a
    log-format alias even there and has to be doubled - HAProxy says so itself
    when it refuses to start: "Maybe you want to write a single '%', use the
    syntax '%%'". A single quote - a CSP's 'self' - closes the quoting, is
    written escaped and opens it again: `'\\''`, one word to HAProxy (measured
    on 3.4.7, 26-11-19).
    """

    lines: list[str] = []
    for phase, actions in (
        ("request", proxy.headers.request),
        ("response", proxy.headers.response),
    ):
        for name, value in actions.assign:
            lines.append(f"    http-{phase} set-header {name} '{_edited_value(value)}'")
        for name, value in actions.append:
            lines.append(f"    http-{phase} add-header {name} '{_edited_value(value)}'")
        for name in actions.remove:
            lines.append(f"    http-{phase} del-header {name}")
    return lines


def _redirect_rules(route: Route) -> list[str]:
    """A redirect route's `http-request redirect` lines, with the path kept where asked (B586).

    What follows the route's path is the request's path and query from the
    byte after it: the route matched because the path begins with it, byte for
    byte, so `bytes` takes exactly the rest - no pattern, whose commas and
    brackets a path may hold. `route_match.redirect_target` says the same.

    A location that ends in `/` loses it when a path follows, so the slash is
    not doubled, and keeps it when none does (review 26-12-13, GA-03): a
    request for the route's own path, with or without a query, is the first
    line's and gets the location as written.
    """

    redirect = route.redirect
    assert redirect is not None  # noqa: S101 - only redirect routes are written here
    location = _header_value(redirect.location)
    code = f"code {redirect.status}"

    def rule(address: str, condition: str = "") -> str:
        return _redirect_location_rule(address, code, condition, quoted=True)

    if not redirect.keep_path:
        return [rule(location)]
    if route.path == "/":
        return [rule(location.rstrip("/") + "%[pathq]")]
    rest = f"%[pathq,bytes({len(route.path)})]"
    if not location.endswith("/"):
        return [rule(location + rest)]
    return [
        rule(location + rest, f" if {{ path -m str {route.path} }}"),
        rule(location.rstrip("/") + rest),
    ]


def _redirect_location_rule(
    address: str, code: str, condition: str = "", *, quoted: bool = False
) -> str:
    """The one place an `http-request redirect location` line is written.

    The address is a log-format string: quoted, so a `#` is not a comment, and
    with `%` doubled, so it is not read as an expression. `quoted` says the
    address has had its `%` doubled already, for a caller that adds
    `%[pathq]` expressions of its own to it.
    """

    if not quoted:
        address = _header_value(address)
    return f"    http-request redirect location '{address}' {code}{condition}"


def _header_value(value: str) -> str:
    return value.replace("%", "%%")


def _edited_value(value: str) -> str:
    """A header edit's value, inside single quotes; see `_header_lines`."""

    return _header_value(value).replace("'", "'\\''")


def _hsts_value(hsts: Hsts) -> str:
    value = f"max-age={hsts.max_age}"
    if hsts.include_subdomains:
        value += "; includeSubDomains"
    return value


def _server_address(server: Server, resolvers: str | None, *, shared: bool = False) -> str:
    """How a member's address is kept current, when it is a name.

    Without a resolvers section HAProxy looks a hostname up once, while it is
    starting, and keeps that answer until the next reload. A container host
    that changes address, a rebuilt VM, a moved service - all of them take the
    site down until somebody happens to publish again, and in the interface it
    looks like a dead backend rather than like stale DNS.

    `init-addr last,libc,none` is what makes that safe in the other direction
    too: if DNS is unreachable at startup the server begins disabled instead of
    HAProxy refusing to start. Measured on 3.4.4 here - it is a notice, not an
    error. An address needs none of this, so it gets none of it.

    `shared` is a name the pool has on another port too. HAProxy gives an
    address found by a resolvers section to one server of a name and leaves the
    others without, which is meant for a name with one address per server: the
    second port never got any traffic (measured on 3.4.10, 26-12-23).
    """

    if resolvers is None:
        return ""
    try:
        address_ranges.plain_address(server.host)
    except ValueError:
        same = " resolve-opts allow-dup-ip" if shared else ""
        return f" resolvers {resolvers}{same} init-addr last,libc,none"
    return ""


def _backend(
    proxy: Proxy,
    backend: Backend,
    rewrites: list[str],
    source: str | None,
    resolvers: str | None = None,
    rate: Sequence[str] = (),
) -> list[str]:
    name = backend_name(proxy, backend.name)
    raw = proxy.listen.protocol == "tcp"
    #
    # A pool written by hand (B224) is the text's: the balance, the pool's
    # timeouts, the checks, the cookie and the servers come from it, and the
    # cluster's defaults where it says nothing. Written here as well they would
    # be two answers in one section, and HAProxy takes the later one without a
    # word - measured on 3.4.6, 2026-10-01.
    #
    by_hand = backend.written_by_hand
    lines = [
        "",
        f"backend {name}",
        f"    guid {backend_guid(proxy.name, backend.name)}",
        f"    mode {'tcp' if raw else 'http'}",
    ]
    if not by_hand:
        lines += [
            f"    balance {_balance(backend)}",
            f"    timeout connect {TIMEOUT_CONNECT}",
            f"    timeout server {backend.server_timeout or TIMEOUT_SERVER}",
        ]
    if not raw and not by_hand:
        #
        # Both are HTTP-only and HAProxy says so in a warning rather than an
        # error: the tunnel timeout is what an upgraded connection lives on,
        # and a raw stream is already a tunnel, while `forwardfor` writes a
        # header a raw connection has nowhere to put.
        #
        lines.append(f"    timeout tunnel {TIMEOUT_TUNNEL}")
    lines += [
        f"    retries {RETRIES}",
        "    option redispatch",
    ]
    if not raw:
        lines.append("    option forwardfor")
    if source is not None:
        #
        # The address this pool is reached from. Written per backend because
        # that is the only place HAProxy takes it. It is the VIP's own source
        # unless the object named another: traffic normally leaves from the
        # address paired with the one it arrived on, which is what a firewall
        # rule further in is written against.
        #
        lines.append(f"    source {source}")
    #
    # Before every other request rule, so a source over its limit is refused
    # before its path is rewritten or its headers are touched.
    #
    lines.extend(rate)
    lines.extend(rewrites)
    lines.extend(_header_lines(proxy))
    lines.extend(_unavailable_lines(proxy))

    if backend.max_connections is not None and not by_hand:
        #
        # What does not fit on a server waits here rather than being refused.
        # HAProxy takes this wait from `timeout connect` when nobody says
        # otherwise - read from its documentation on this machine - and it is
        # written out so the file says how long a queued request may wait
        # instead of leaving it to be inferred from another line.
        #
        lines.append(f"    timeout queue {TIMEOUT_CONNECT}")

    if backend.cookie is not None:
        #
        # `insert` adds the cookie, `indirect` removes it again before the
        # request reaches the application so it never sees a cookie it did not
        # set, and `nocache` stops a shared cache from storing one visitor's
        # cookie and handing it to the next.
        #
        lines.append(f"    cookie {backend.cookie} insert indirect nocache")

    if not by_hand:
        lines.extend(_health_lines(backend))

    named = Counter(server.host.lower() for server in backend.servers)
    for index, server in enumerate(backend.servers):
        name = server_name(index)
        #
        # The server's own value, not the row's name: a visitor stays on the
        # server they were given when the list is put in another order.
        #
        stays = server_cookie(proxy.name, backend.name, server)
        cookie = f" cookie {stays}" if backend.cookie is not None else ""
        backup = " backup" if server.backup else ""
        weight = f" weight {server.weight}" if server.weight is not None else ""
        limit = f" maxconn {backend.max_connections}" if backend.max_connections else ""
        #
        # Per server rather than per backend, because that is where HAProxy
        # takes both: the limit is one machine's capacity and the ramp is one
        # machine coming back, and a pool-wide number would be neither.
        #
        ramp = f" slowstart {backend.slow_start}" if backend.slow_start else ""
        lines.append(
            f"    server {name} {server.host}:{server.port}"
            f" guid {server_guid(proxy.name, backend.name, server)}"
            f"{_server_tls(backend, server)}{_http2(backend)}"
            f"{_server_address(server, resolvers, shared=named[server.host.lower()] > 1)}"
            f"{_server_check(backend, server)}{_proxy_protocol(backend)}"
            f"{cookie}{weight}{backup}{limit}{ramp}"
        )
    #
    # Last, so the cluster's brake and the object's limit have run and the
    # text can read their counters (B223 point 2).
    #
    if proxy.advanced is not None:
        lines.extend(advanced_config.block(proxy.name, proxy.advanced.placement.backend))
    return lines


def _unavailable_lines(proxy: Proxy) -> list[str]:
    """The three answers that mean the pool could not serve the request.

    502, 503 and 504 look identical to a visitor - a grey page from something
    that is not the site - and telling them apart is the operator's job, not
    theirs. One message covers all three so the answer does not depend on which
    way the pool failed.

    Written per backend because that is where HAProxy takes it, and because a
    message naming the site would be wrong in a shared frontend.

    A string rather than a file: `errorfile` would need HTML carried to every
    node and versioned with the release, which is a lot of machinery for a
    sentence. Measured on 3.4.4 on this machine.
    """

    if proxy.unavailable is None:
        return []
    return [
        f"    http-error status {status} content-type {MESSAGE_TYPE} "
        f'string "{_message(proxy, proxy.unavailable.message)}"'
        for status in (502, 503, 504)
    ]


def _health_lines(backend: Backend) -> list[str]:
    """What the check says, once connected. How it connects is the server line's alone.

    No `tcp-check connect` and no `http-check connect`: written out, either
    makes a connection of its own that takes nothing from the server line but
    what it repeats. A pool over TLS was asked in plaintext, and a pool that
    expects the PROXY header was sent none, so its servers were down while they
    served (measured on 3.4.11 and 3.5.2, 26-12-24). Left out, HAProxy connects
    as the server line says: its port, its TLS, its name, its PROXY header.
    """

    health = backend.health
    if health.type in ("disabled", "dns", "udp"):
        return []

    if only_greets(backend, health):
        return ["    option ssl-hello-chk"]

    if health.type == "ldap":
        return ["    option ldap-check"]

    if health.type == "smtp":
        return [f"    option smtpchk HELO {health.helo}" if health.helo else "    option smtpchk"]

    if health.type == "tcp":
        if health.expect is None:
            return []
        lines = ["    option tcp-check"]
        if health.send is not None:
            lines.append(f"    tcp-check send {health.send}")
        lines.append(f"    tcp-check expect string {health.expect}")
        return lines

    lines = ["    option httpchk"]
    send = f"    http-check send meth {health.method} uri {health.path}"
    if health.host is not None:
        #
        # Without this a backend doing name-based virtual hosting answers the
        # check with a 404 or a redirect, and a healthy pool is reported down.
        #
        send += f" hdr Host {health.host}"
    lines.append(send)
    lines.append(f"    http-check expect status {health.expect_status}")
    if health.expect_body is not None:
        lines.append(f"    http-check expect string {health.expect_body}")
    return lines


def _check_encryption(backend: Backend, health: Health) -> str:
    """Whether the check speaks TLS, in HAProxy's words rather than the form's.

    Three answers for a TLS pool, and every one of them was measured on 3.4.4
    on this machine on 2026-09-05, against a local TLS server and a local
    plaintext one, with `show stat` as the verdict rather than `haproxy -c`:

    * **Following the pool** writes nothing. A TLS pool checked on its traffic
      port inherits the handshake - `L7OK 200` - and a plain pool is checked in
      plain.
    * **A check port breaks that inheritance.** A TLS pool with `check port`
      and nothing said ran the check *in plaintext* and answered `L7OK 200`
      from a plaintext port, which is why `check-ssl` is written there. Sent to
      a port that does not speak TLS it is `L6RSP` and the server goes down -
      the same code that reached the health card and cost an evening.
    * **`no-check-ssl` is the way to say plaintext on a TLS pool**, and it
      works: `L7OK 200` against the plaintext port while traffic stays on TLS.
      Without it the combination could not be expressed at all.

    A plain pool has nothing to follow, so a TLS check there is `check-ssl`
    under the check's own exchange, or the greeting (`only_greets`). Measured on
    3.4.11 and 3.5.2, 26-12-24.

    The line beside them, `verify none` for a TLS check on a plain pool, is on the
    server line rather than here - it is a property of the connection, not of
    the check - and lives in `_server_tls` with the rest of them.
    """

    #
    # What the answer is comes from `check_policy`; this decides how to write
    # it. The two used to be one function here, and the interface's probe held
    # a second copy of the deciding half - which drifted, and cost B92.
    #
    if not check_speaks_tls(backend, health):
        #
        # Only where there is something to opt out of. On a plain pool the
        # check is already plaintext, and the word would say a decision was
        # made where none was needed.
        #
        return " no-check-ssl" if backend.tls is not None else ""
    if only_greets(backend, health):
        #
        # The greeting is the check's own bytes on a plain connection.
        #
        return ""
    if backend.tls is None or health.port is not None:
        #
        # Nothing to inherit from a plain pool, and inheritance stops at a
        # different port, so what would have been implied is written out. The
        # decision is unchanged - the check speaks TLS either way - and only
        # its spelling depends on the pool and on where the check is sent.
        #
        return " check-ssl"
    return ""


def _proxy_protocol(backend: Backend) -> str:
    """The client's address to the server in a PROXY v2 header (B279).

    The check sends one too, with `check-send-proxy`: a server that expects
    the header closes a connection that opens without it, so a check without
    it fails on every server and the pool stands down while it would serve.
    """

    if backend.proxy_protocol is None:
        return ""
    check = " check-send-proxy" if backend.health.type != "disabled" else ""
    return f" send-proxy-v2{check}"


def _server_check(backend: Backend, server: Server) -> str:
    """The check on the server line, with whether it is encrypted beside it.

    HAProxy's own documentation for 3.4.4 on this machine, under `ssl`: "health
    checks are automatically sent in SSL too unless there is a 'port' or an
    'addr' directive indicating the check should be sent to a different
    location." Which of the three answers that leaves is `_check_encryption`.
    """

    health = backend.health
    if health.type == "disabled":
        return ""
    port = f" port {health.port}" if health.port is not None else ""
    encrypted = _check_encryption(backend, health)
    #
    # The name the traffic sends, on the check too (B413). `sni` on the server
    # line reaches the traffic and not the check, so a check of a verified pool
    # handshook with no name. A server that picks its certificate by name -
    # Authentik, measured 2026-10-31 - then answers with a fallback of its
    # own, verification fails and every server is marked down while the pool
    # serves every visitor who names it. With `check-sni` the check comes up,
    # and a name the certificate does not carry takes it down: "Server
    # presented an SSL certificate different from the expected one", as the
    # traffic would fail. Measured on 3.4.7, 2026-10-31; B105 measured the
    # name arriving on 3.4.4. An earlier reading on 2026-09-04 had `check-sni`
    # failing the check, and never reproduced.
    #
    named = (
        f" check-sni {server.host}"
        if backend.tls is not None
        and backend.tls.verify != "none"
        and check_speaks_tls(backend, health)
        else ""
    )
    #
    # What the object writes, or ours - see `DEFAULT_FAST_INTERVAL`.
    #
    fast = health.fast_interval or DEFAULT_FAST_INTERVAL
    down = health.down_interval or DEFAULT_DOWN_INTERVAL
    faster = f" fastinter {fast} downinter {down}"
    return (
        f" check{port}{encrypted}{named} inter {health.interval}{faster}"
        f" rise {health.rise} fall {health.fall}"
    )


def _http2(backend: Backend) -> str:
    """HTTP/2 to the servers (B517 p. 14): by ALPN over TLS, by prior knowledge in plain.

    Measured on 3.4.8: the http check follows either, so it asks over HTTP/2 as
    the traffic does. `alpn h2` offers HTTP/2 alone; a server that does not take
    it is spoken to over HTTP/1.1, by the traffic and the check alike.

    `ws h1` keeps a WebSocket upgrade on HTTP/1.1 to the server. Without it
    HAProxy sends the upgrade as an extended CONNECT (RFC 8441), which many
    servers do not take, and the visitor gets a 502 while the pages and the
    check stay green. Ordinary requests still go over HTTP/2; measured 26-11-20
    on HAProxy 3.4.8, in plain (`proto h2 ws h1`) and over TLS (`alpn h2 ws h1`).
    """

    if backend.http_version != "2":
        return ""
    if backend.tls is not None:
        #
        # A plaintext check on a TLS pool does not follow the server's ALPN and
        # spoke HTTP/1.1 (SOCKERR against an HTTP/2 port, measured 26-11-20).
        #
        plain_check = backend.health.type == "http" and backend.health.tls is False
        return " alpn h2 ws h1" + (" check-proto h2" if plain_check else "")
    #
    # A TLS check on a plain pool follows `proto h2`, measured; it offers h2 by
    # ALPN as well, for a server that speaks HTTP/2 over TLS only by ALPN.
    #
    tls_check = backend.health.type == "http" and backend.health.tls is True
    return " proto h2 ws h1" + (" check-alpn h2" if tls_check else "")


def _server_tls(backend: Backend, server: Server) -> str:
    """How this pool is reached, when it is reached over TLS.

    `@system-ca` is HAProxy's own name for the trust store the operating system
    maintains. Naming it rather than writing a path keeps an environment value
    out of the generator - and `verify required` without a CA is refused by
    HAProxy outright, measured on 3.4.4, so there is no silent third option
    where verification quietly does nothing.

    **`sni` is not optional here.** Measured on 3.4.4 on 2026-09-04, against a
    pool whose certificate a browser and `openssl s_client` both accept:
    `ssl verify required ca-file @system-ca` without `sni` fails the handshake
    on every request - `SC--`, no connection established, three retries in a
    millisecond - and the site answers 503 while its health check stays green.
    Adding `sni` fixed it; `verifyhost` alone did not. Five configurations were
    compared to isolate that, and the TLS policy turned out to be innocent.

    The name comes from the server's own host, which the model has already
    required to be a name rather than an address for exactly this reason.
    """

    if backend.tls is None:
        #
        # A plain pool whose check speaks TLS anyway - a health endpoint on its
        # own TLS port, which happens. HAProxy defaults server-side SSL to
        # verifying, and refuses a configuration that verifies with no CA:
        # "verify is enabled by default but no CA file specified". `verify
        # none` alone, without `ssl`, answers that without making the pool
        # itself TLS - measured `L7OK 200` on 3.4.4, 2026-09-05.
        #
        # Not verified. A certificate is checked against a name, and a plain
        # pool's servers need not have one - an address is allowed here, and
        # `_server_check` names only a verified pool's servers. The form says
        # this in a sentence rather than leaving it to be discovered here.
        #
        health = backend.health
        return " verify none" if health.tls is True and not only_greets(backend, health) else ""
    #
    # Two answers on one line, and they are separate questions. `verify` is
    # whether the certificate has to be trusted; the policy is how old the
    # handshake may be. Written in that order because that is how the object
    # reads.
    #
    policy = BACKEND_POLICIES[backend.tls.policy]
    if backend.tls.verify == "none":
        return f" ssl verify none{policy}"
    if backend.tls.verify == "ca":
        #
        # One of the cluster's own authorities (B276), from the directory the
        # node keeps them in. The node's trust store is not touched, and `sni`
        # is required for the reason it is with `@system-ca`.
        #
        authority = f"{NODE_CERTIFICATE_DIR}/{AUTHORITY_DIRECTORY}/{backend.tls.ca}.pem"
        return f" ssl verify required ca-file {authority} sni str({server.host}){policy}"
    return f" ssl verify required ca-file @system-ca sni str({server.host}){policy}"
