"""What each named TLS policy means, and where the cipher lists came from.

One place, because there were two. The generator held these lists and each
cluster's `core/haproxy.cfg` held its own copy of the same Mozilla
recommendation; measured 2026-09-04, they had drifted by one cipher
(`DHE-RSA-CHACHA20-POLY1305`, present here and missing there). Two readers of
one list that look correct on their own is the hardest kind of difference to
find, so the list lives here and everything that needs it asks.

Why the lists are whole
-----------------------
A cipher list is an *ordered* preference: OpenSSL walks it and takes the first
the client also offers. Code that assembled one out of shared pieces would make
that order an accident of how the pieces were joined, so each list is written
out in full, in its order, even where two of them overlap.

A TLS profile (B572) narrows a built-in one: it keeps some of these names and
drops the rest, and what it keeps stays in the order written here. A profile has
no order of its own to choose, so the order is never somebody's accident.

Why there is no free-text field anywhere above this
---------------------------------------------------
These are raw OpenSSL syntax, and the project has decided not to have a field
somebody pastes raw syntax into - see the plan's scope section. The interface
chooses a name; this module is where a name becomes syntax.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import date

from haprion.digits import is_digits

#
# Where these came from, so the next reader does not have to guess how old they
# are. Verified against the published guideline rather than copied from memory:
# the intermediate list below is v5.7's, cipher for cipher and in its order.
#
# `REVIEWED` is the date somebody last *looked*, which is not the same as the
# date the list last changed - Mozilla's intermediate list moves rarely, and a
# review that confirms it is unchanged is still a review. Move the date when you
# look, whether or not you edit anything below it.
#
# Deliberately not fetched at build or run time. A generator that must reach the
# network to emit a configuration cannot run where configuration is generated,
# and an external source that can quietly change a published configuration has
# the wrong shape for this.
#
MOZILLA_GUIDELINE = "5.7"
MOZILLA_GUIDELINE_URL = "https://ssl-config.mozilla.org/guidelines/5.7.json"
REVIEWED = date(2026, 9, 4)

#
# How long a review stays good before the suite asks for another. Long, because
# these lists change on the order of years and a check that cries every quarter
# is one somebody learns to silence. `test_tls_policy` fails when it expires.
#
REVIEW_INTERVAL_DAYS = 548

#
# Mozilla "intermediate": what a general-purpose listener should offer. TLS 1.2
# and 1.3, and the 1.2 suites are all AEAD - there is no CBC and no SHA-1 here,
# which is also why this list cannot reach below TLS 1.2. AES-GCM requires 1.2.
#
TLS_1_2_CIPHER_NAMES = (
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-CHACHA20-POLY1305",
)
TLS_1_2_CIPHERS = ":".join(TLS_1_2_CIPHER_NAMES)

#
# TLS 1.3 names its suites separately from the 1.2 ciphers, and HAProxy takes
# them on their own keyword. The same three in both Mozilla configurations.
#
TLS_1_3_SUITE_NAMES = (
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
)
TLS_1_3_CIPHERSUITES = ":".join(TLS_1_3_SUITE_NAMES)

#
# The groups a TLS profile may narrow the key exchange to (B572), in the order
# a client is offered them: the post-quantum hybrid first, as OpenSSL's own
# default has it, then the classical curves. A profile that names none takes
# the node's OpenSSL default (B580), which also offers X448, P-521 and the FFDHE
# groups in TLS 1.3 (measured on HAProxy 3.4.9, 26-12-11) - which is what every
# built-in policy does, since none of them writes `curves`.
#
CURVE_NAMES = ("X25519MLKEM768", "X25519", "P-256", "P-384")

#
# Mozilla "old": what reaches an appliance that was current a decade ago. Every
# suite the intermediate list has, and then the CBC and SHA-1 ones that are the
# only thing TLS 1.1 can speak - AES-GCM requires TLS 1.2, so an old device can
# be reached with CBC and HMAC-SHA1 or not at all.
#
# It exists for the *backend* side only. The listener faces clients nobody can
# name, and lowering what everyone is offered for the sake of a visitor who may
# not exist is the wrong trade; a backend is a named device on a network the
# operator owns, and the reason to allow this is that device. See B82.
#
TLS_OLD_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:"
    "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:"
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:"
    "ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:"
    "DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA256:AES256-SHA256:"
    "AES128-SHA:AES256-SHA:DES-CBC3-SHA"
)

#
# OpenSSL's own security level, and the second gate. It is not a cipher: level 2
# is the default on the nodes and refuses everything below TLS 1.2 whatever
# `ssl-min-ver` says, so the list above reaches nothing without this beside it.
#
# Measured on HAProxy 3.4.4 against a TLS 1.1 backend: the list alone answered
# 503, the list with this answered 200. It rides on the one `server` line that
# asked for it and reaches no listener and no other pool.
#
SECURITY_LEVEL_OFF = "@SECLEVEL=0"

#
# The versions a profile may take, and the `ssl-min-ver`/`ssl-max-ver` each one
# is. The floor is TLS 1.2 for every one of them (B82).
#
VERSIONS: Mapping[str, tuple[str, str | None]] = {
    "tls12-13": ("TLSv1.2", None),
    "tls13": ("TLSv1.3", None),
    "tls12": ("TLSv1.2", "TLSv1.2"),
}
VERSION_LABELS: Mapping[str, str] = {
    "tls12-13": "TLS 1.2 and 1.3",
    "tls13": "TLS 1.3 only",
    "tls12": "TLS 1.2 only",
}

#
# A profile's name, as a VIP's `tls` names it. Lowercase so that it reads as a
# name and not a label, and never one of the built-in three - a VIP that says
# `modern` means the built-in one, whatever a cluster calls its own.
#
PROFILE_NAME = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
MAX_PROFILES = 16
MAX_DESCRIPTION = 200


@dataclass(frozen=True, slots=True)
class TlsProfile:
    """A named set of what a listener accepts: versions, suites, ciphers, curves (B572).

    The lists hold catalogue names in catalogue order, and only the ones the
    versions use: a profile that is TLS 1.3 only has no TLS 1.2 ciphers.
    `curves` None is the node's default (B580); a tuple is never empty.
    """

    name: str
    versions: str
    tls13_suites: tuple[str, ...] = ()
    tls12_ciphers: tuple[str, ...] = ()
    curves: tuple[str, ...] | None = None
    description: str = ""

    @property
    def speaks_tls13(self) -> bool:
        return VERSIONS[self.versions][1] is None

    @property
    def speaks_tls12(self) -> bool:
        return VERSIONS[self.versions][0] == "TLSv1.2"


def profile_terms(profile: TlsProfile) -> str:
    """What a profile means on a bind line, in the order the built-in policies write it."""

    floor, ceiling = VERSIONS[profile.versions]
    terms = f" ssl-min-ver {floor}"
    if ceiling is not None:
        terms += f" ssl-max-ver {ceiling}"
    if profile.speaks_tls12:
        terms += f" ciphers {':'.join(profile.tls12_ciphers)}"
    if profile.speaks_tls13:
        terms += f" ciphersuites {':'.join(profile.tls13_suites)}"
    if profile.curves is not None:
        terms += f" curves {':'.join(profile.curves)}"
    return terms


#
# The three a VIP could name before profiles, as the profiles they are. They
# cannot be changed, only copied, and every cluster has them.
#
BUILT_IN_PROFILES: Mapping[str, TlsProfile] = {
    "intermediate": TlsProfile(
        name="intermediate",
        versions="tls12-13",
        tls13_suites=TLS_1_3_SUITE_NAMES,
        tls12_ciphers=TLS_1_2_CIPHER_NAMES,
    ),
    "modern": TlsProfile(name="modern", versions="tls13", tls13_suites=TLS_1_3_SUITE_NAMES),
    "tls12only": TlsProfile(name="tls12only", versions="tls12", tls12_ciphers=TLS_1_2_CIPHER_NAMES),
}
BUILT_IN_LABELS: Mapping[str, str] = {
    "intermediate": "TLS 1.2 and 1.3",
    "modern": "TLS 1.3 only",
    "tls12only": "TLS 1.2 only",
}

#
# What each policy a VIP may name means on a bind line. The names are
# `config.TLS_POLICY_NAMES`.
# All three were put through `haproxy -c` on 3.4.4, and all three were run
# against a real client: `modern` gave a TLS 1.2 client no handshake at all,
# and `tls12only` answered a TLS 1.3 client with `alert protocol version` (70)
# while still refusing TLS 1.1 at the floor.
#
# `tls12only` is the one policy here that closes the top rather than the
# bottom, which is why it is the one that names `ssl-max-ver`. It exists for a
# client that breaks on TLS 1.3 and for nothing else: choosing it turns off the
# only version whose handshake has no known weakness, so the interface says so
# beside the field rather than leaving the name to carry the warning.
#
# No `ciphersuites` on it. Those name TLS 1.3 suites, and a listener that
# cannot reach 1.3 has nothing to do with them.
#
TLS_POLICIES = {name: profile_terms(profile) for name, profile in BUILT_IN_PROFILES.items()}


def profile_named(name: str, profiles: Mapping[str, TlsProfile]) -> TlsProfile | None:
    """The profile a VIP's `tls` names: a built-in one, else the cluster's; None if neither."""

    return BUILT_IN_PROFILES.get(name) or profiles.get(name)


#
# Which certificate keys a TLS 1.2 cipher can be served with. TLS 1.3 does not
# tie the cipher to the key, so only a profile that speaks 1.2 is asked (26-12-10:
# `haproxy -c` accepts a list that fits no certificate, and the client finds out).
#
def serves_key(profile: TlsProfile, key: str) -> bool:
    """Whether a client that speaks only TLS 1.2 can be served this key type under the profile."""

    if not profile.speaks_tls12:
        return True
    marker = {"rsa": "-RSA-", "ecdsa": "-ECDSA-"}.get(key)
    if marker is None:
        return True
    return any(marker in cipher for cipher in profile.tls12_ciphers)


#
# The two `global` keywords a cluster's own `core/haproxy.cfg` uses to say the
# same thing this module says. The floor - `ssl-default-bind-options
# ssl-min-ver` - is deliberately not checked here: which versions a listener
# accepts is about to become a choice per VIP and per object, and a check that
# pinned one answer would have to be unpicked to build that.
#
_CORE_KEYWORDS = ("ssl-default-bind-ciphers", "ssl-default-bind-ciphersuites")

#
# The other thing a cluster's `core/` has to say. A generated bind line reaches
# its certificate list by a path relative to the file it is written in, and
# without this HAProxy resolves that against whatever directory it was started
# from - which on a node is not the directory the release is in.
#
# Checked here rather than left to fail on the node, because it fails *late*:
# the manager's own sandbox validation runs from a directory where the relative
# path happens to work, so a cluster missing the line would publish cleanly and
# refuse to start where it matters.
#
DEFAULT_PATH_LINE = "default-path config"

#
# Diffie-Hellman parameters for the DHE ciphers on the TLS 1.2 list (B571):
# RFC 7919's ffdhe2048, as Mozilla's guideline sets them. Without any, OpenSSL
# offers no DHE cipher at all, and the three on the list were never offered
# (measured 26-12-09 on HAProxy 3.4.9: a client offering only
# DHE-RSA-AES128-GCM-SHA256 got a handshake failure). Written by `openssl
# genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048` (OpenSSL 3.5.5); a
# test reads it back as that group. Public, the same for everyone, and carried
# in the release (`tls/`), so a node needs nothing installed for it (B576).
#
DH_PARAMS_FILE = "ffdhe2048.pem"
FFDHE2048 = """-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
"""
#
# How much of each TLS connection's ClientHello HAProxy keeps for the record of
# a failed handshake: what the client offered (B570, B575). One buffer per TLS
# connection. 96 bytes kept the ciphers and lost the versions; 512 kept both
# for every client measured (26-12-10).
#
CAPTURE_BUFFER_SIZE = 512
#
# The `global` keywords the generated layer sets itself (B576). A core that sets
# one too is refused: two values, and which one counts depends on which file
# HAProxy read last.
#
GENERATED_GLOBAL_KEYWORDS = ("ssl-dh-param-file", "tune.ssl.capture-buffer-size")


def _stated(core_cfg: str, keyword: str) -> str | None:
    """What `core/` sets this keyword to, or None if it does not set it."""

    found = re.search(rf"^[ \t]*{keyword}[ \t]+(\S+)[ \t]*$", core_cfg, re.MULTILINE)
    return found.group(1) if found is not None else None


def core_defaults_problem(core_cfg: bytes, *, cluster: str, config_path: str) -> str | None:
    """Why this cluster's `core/haproxy.cfg` disagrees with these lists, if it does.

    A cluster's own configuration repository carries the same Mozilla
    recommendation on `ssl-default-bind-*`, because those are `global` keywords
    and this project does not own that file - the configuration repositories are
    separate systems on purpose. What this module can do is refuse to publish a
    release built from lists that no longer agree with it.

    Why it is worth refusing rather than warning: a generated bind line that
    names a policy carries the list from here, and everything that names none
    inherits the list from there. When the two disagree, what protects a given
    listener depends on which line HAProxy read last - and both files look
    entirely correct on their own, which is what let them drift by one cipher
    for as long as they did.

    The message is the whole point of the check. Somebody meets it during a
    publish, on a cluster whose configuration they may not have written, and it
    has to be enough on its own.
    """

    text = core_cfg.decode("utf-8", errors="replace")
    if not re.search(rf"^[ \t]*{DEFAULT_PATH_LINE}[ \t]*$", text, re.MULTILINE):
        return (
            f"{cluster}: core/haproxy.cfg does not set `{DEFAULT_PATH_LINE}`.\n"
            f"\n"
            f"  Fix it, then publish again:\n"
            f"    sudoedit {config_path}/core/haproxy.cfg\n"
            f"    add this line to the `global` section:\n"
            f"      {DEFAULT_PATH_LINE}\n"
            f"\n"
            f"  Why this stops a publish: a generated bind line names its certificate list\n"
            f"  by a path relative to the file it is written in, and without this HAProxy\n"
            f"  resolves that against whatever directory it was started from. The manager's\n"
            f"  own validation would pass and the node would refuse to start, which is the\n"
            f"  worst place to find out.\n"
            f"\n"
            f"  It changes how every relative path in the configuration resolves. Generated\n"
            f"  configuration writes absolute paths throughout, so read your `manual/` and\n"
            f"  `core/conf.d` files for a relative `crt`, `map` or `errorfile` before adding\n"
            f"  it - there were none in either cluster here when this was written.\n"
            f"\n"
            f"  A revert is never stopped by this."
        )
    for keyword in GENERATED_GLOBAL_KEYWORDS:
        if _stated(text, keyword) is None:
            continue
        return (
            f"{cluster}: core/haproxy.cfg sets {keyword}, which the generated configuration\n"
            f"sets itself.\n"
            f"\n"
            f"  Fix it, then publish again:\n"
            f"    sudoedit {config_path}/core/haproxy.cfg\n"
            f"    remove the {keyword} line from the `global` section\n"
            f"\n"
            f"  Why this stops a publish: the generated configuration sets the\n"
            f"  Diffie-Hellman parameters the TLS 1.2 list needs and what HAProxy keeps\n"
            f"  of a failed handshake for the traffic log. With a second value in core/,\n"
            f"  which one counts depends on which file HAProxy read last.\n"
            f"\n"
            f"  A revert is never stopped by this."
        )
    expected = {
        "ssl-default-bind-ciphers": TLS_1_2_CIPHERS,
        "ssl-default-bind-ciphersuites": TLS_1_3_CIPHERSUITES,
    }

    for keyword in _CORE_KEYWORDS:
        stated = _stated(text, keyword)
        wanted = expected[keyword]
        if stated == wanted:
            continue

        if stated is None:
            what = f"core/haproxy.cfg does not set {keyword} at all"
        else:
            have = stated.split(":")
            want = wanted.split(":")
            missing = [name for name in want if name not in have]
            extra = [name for name in have if name not in want]
            differences = []
            if missing:
                differences.append(f"missing {', '.join(missing)}")
            if extra:
                differences.append(f"carrying {', '.join(extra)}, which is not on the list")
            if not differences:
                differences.append("in a different order, and the order is a preference")
            what = f"core/haproxy.cfg's {keyword} is {' and '.join(differences)}"

        return (
            f"{cluster}: {what}.\n"
            f"\n"
            f"  Fix it, then publish again:\n"
            f"    sudoedit {config_path}/core/haproxy.cfg\n"
            f"    set {keyword} to exactly this, in this order:\n"
            f"      {wanted}\n"
            f"\n"
            f"  Why this stops a publish: a generated bind line that names a TLS policy\n"
            f"  carries the list from haprion/tls_policy.py, and every listener that\n"
            f"  names no policy inherits the list from core/. While the two disagree, what\n"
            f"  protects a listener depends on which line HAProxy read last - and both\n"
            f"  files look correct on their own.\n"
            f"\n"
            f"  The list is Mozilla's guideline v{MOZILLA_GUIDELINE} ({MOZILLA_GUIDELINE_URL}),\n"
            f"  last checked {REVIEWED}. A deliberate change belongs in tls_policy.py first,\n"
            f"  and in every cluster's core/ after it.\n"
            f"\n"
            f"  A revert is never stopped by this: going back to a release that was good\n"
            f"  before must not depend on a file being current."
        )

    return None


#
# HAProxy's own number of stick counter slots when `global` names none, and the
# line that raises it. Generated configuration uses up to `sc4` once an object
# has dynamic blocking (B271) or a `block` deny rule (B525), and `sc5` once one has path limits (B520).
#
DEFAULT_STICK_COUNTERS = 3
STICK_COUNTERS_KEYWORD = "tune.stick-counters"
_TRACK_SLOT = re.compile(rb"\btrack-sc(\d+)\b")
GENERATED_CONFIGURATION = "managed/generated/"
#
# The admin socket the nodes list and lift blocks on (`cluster_definition.
# MANAGER_SOCKET`; a test holds the two together).
#
MANAGER_SOCKET = "/run/haproxy/manager.sock"
BLOCK_COUNTERS = 5
#
# The slot path limits count on (`generate.PATH_LIMIT_COUNTER`; a test holds
# the two together). It needs no socket: nothing lists or lifts a count.
#
PATH_LIMIT_SLOT = 5


def stick_counters_problem(
    files: Mapping[str, bytes], *, cluster: str, config_path: str
) -> str | None:
    """Why this release uses more stick counter slots than its core allows, if it does.

    The slots a release needs are read from what it carries: the highest
    `track-scN` in its generated configuration needs N+1. Checked before the
    sandbox, because there HAProxy answers only "3 track-sc number exceeding 2
    (tune.stick-counters-1) value", which says nothing about which file to change
    or why (measured on 3.4.6, 26-10-10).
    """

    slots: set[int] = set()
    for path, content in files.items():
        if path.startswith(GENERATED_CONFIGURATION) and path.endswith(".cfg"):
            slots.update(int(slot) for slot in _TRACK_SLOT.findall(content))
    needed = max(slots, default=-1) + 1
    #
    # What the slots past the rate limit's are for, in the refusal's words. A
    # slot the advanced text tracks counts as the blocking's, as it always has;
    # so does a deny rule's block, which marks on the dynamic block's slot (B525).
    #
    blocking = any(slot >= BLOCK_COUNTERS - 1 and slot != PATH_LIMIT_SLOT for slot in slots)
    uses = (
        " and ".join(
            what
            for what, used in (
                ("blocking", blocking or bool(slots & {3})),
                ("path limits", PATH_LIMIT_SLOT in slots),
            )
            if used
        )
        or "blocking"
    )
    core = files.get("core/haproxy.cfg", b"").decode("utf-8", errors="replace")
    stated = _stated(core, re.escape(STICK_COUNTERS_KEYWORD))
    have = int(stated) if stated is not None and is_digits(stated) else DEFAULT_STICK_COUNTERS
    if needed <= have:
        if blocking and not re.search(
            rf"^[ \t]*stats socket {re.escape(MANAGER_SOCKET)}[ \t].*\blevel admin\b",
            core,
            re.MULTILINE,
        ):
            #
            # Blocking would work and nobody could see or lift a block: the
            # node lists and clears them only on this socket (review
            # 26-10-10, F3).
            #
            return (
                f"{cluster}: an object blocks addresses, and core/haproxy.cfg has no admin "
                f"socket for the nodes to list and lift blocks on.\n"
                f"\n"
                f"  Fix it, then publish again:\n"
                f"    sudoedit {config_path}/core/haproxy.cfg\n"
                f"    add this line to the `global` section:\n"
                f"      stats socket {MANAGER_SOCKET} mode 600 level admin\n"
                f"\n"
                f"  Without it a block works, but no page shows it and nothing can lift it\n"
                f"  before its time runs out."
            )
        return None
    return (
        f"{cluster}: an object uses {uses}, which needs {needed} stick counters, "
        f"and core/haproxy.cfg allows {have}.\n"
        f"\n"
        f"  Fix it, then publish again:\n"
        f"    sudoedit {config_path}/core/haproxy.cfg\n"
        f"    add this line to the `global` section:\n"
        f"      {STICK_COUNTERS_KEYWORD} {needed}\n"
        f"\n"
        f"  Why this stops a publish: blocking and path limits count an address\n"
        f"  on counters of their own, past the cluster's brake and the object's rate limit,\n"
        f"  and HAProxy keeps three unless `global` says otherwise. `global` is the\n"
        f"  cluster's own file, which the generator never writes."
    )


def core_defaults_lines(indent: str = "    ") -> str:
    """The `global` lines a cluster's `core/haproxy.cfg` is expected to carry.

    Rendered from the same constants the check compares against, so the
    installation guide, a test fixture and the refusal cannot come to show three
    slightly different lists. The floor line is included because a person
    setting up a cluster needs the whole block, not the part this file polices.
    """

    return (
        f"{indent}ssl-default-bind-ciphers {TLS_1_2_CIPHERS}\n"
        f"{indent}ssl-default-bind-ciphersuites {TLS_1_3_CIPHERSUITES}\n"
        f"{indent}ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets\n"
    )


#
# The same three names on a `server` line. A pool is reached, not offered, so
# the keywords differ from the bind line's - and `legacy` exists only here.
#
# `intermediate` is what a pool gets when its object names nothing. That is a
# change from having no floor at all, and a deliberate one: without it the
# lowest version a pool may negotiate is whatever OpenSSL on the node was built
# with, which is the same implicit answer the health probe used to give. Nothing
# reachable is lost by saying it out loud - a TLS 1.1 backend was already
# answered with 503 under those defaults, measured on 3.4.4.
#
BACKEND_POLICIES = {
    "modern": f" ssl-min-ver TLSv1.3 ciphersuites {TLS_1_3_CIPHERSUITES}",
    "intermediate": (
        f" ssl-min-ver TLSv1.2 ciphers {TLS_1_2_CIPHERS} ciphersuites {TLS_1_3_CIPHERSUITES}"
    ),
    "legacy": f" ssl-min-ver TLSv1.1 ciphers {TLS_OLD_CIPHERS}:{SECURITY_LEVEL_OFF}",
}

#
# What a pool is held to when its object says nothing.
#
DEFAULT_BACKEND_POLICY = "intermediate"

#
# The floor each name promises, as the node-side probe understands it. The probe
# asks the same question HAProxy will ask, so it has to be held to the same
# answer: a probe with a floor of its own would refuse a backend HAProxy accepts
# and report a healthy pool as broken.
#
BACKEND_MIN_VERSION = {
    "modern": "TLSv1.3",
    "intermediate": "TLSv1.2",
    "legacy": "TLSv1.1",
}

#
# What a check uses when its object names no policy - the same answer
# `DEFAULT_BACKEND_POLICY` gives, said in the vocabulary the node speaks.
#
DEFAULT_MIN_VERSION = BACKEND_MIN_VERSION[DEFAULT_BACKEND_POLICY]
