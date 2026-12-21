"""The cluster's own HAProxy settings: its traffic log, metrics and shared counters.

`managed/cluster.yaml` holds what applies to a whole cluster rather than to an
object or an address (Fas 15, B209): the external targets the traffic log is
sent to, the sources whose answered requests it leaves out, the Prometheus exporter, where the HTTP-01 challenge goes, the port the nodes share their stick
tables over (B270), and the cluster's own TLS profiles, which a VIP names (B579). Application-owned, published through its
own helper like `managed/network.yaml`, and this module is its one parser and
serializer - the form, the helper and the generator all read it through here.

A missing file is a cluster with neither: nothing is sent anywhere and nothing
new listens.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import yaml

from haprion import address_ranges, labels, safe_yaml
from haprion.config import TLS_POLICY_NAMES, ConfigError
from haprion.tls_policy import (
    CURVE_NAMES,
    MAX_DESCRIPTION,
    MAX_PROFILES,
    PROFILE_NAME,
    TLS_1_2_CIPHER_NAMES,
    TLS_1_3_SUITE_NAMES,
    VERSIONS,
    TlsProfile,
)

LOCATION = "managed/cluster.yaml"
#
# The fullest document the parser accepts, rounded up: sixteen TLS profiles with
# every list full and a description of escaped characters, beside four targets,
# 32 sources twice and the rest (B579; `test_cluster_settings` writes it). It is
# also what the interface's saved change may hold (`cluster_change_document_size`).
#
MAX_BYTES = 64 * 1024

#
# A target's name becomes part of rsyslog's action and queue file names on the
# nodes, so it is held to what both accept.
#
TARGET_NAME = re.compile(r"^[a-z][a-z0-9-]{0,23}$")
MAX_TARGETS = 4
#
# rsyslog on the node sends to the receivers (B286), and a receiver that is
# away or slower than the traffic is survived with a queue on the node's disk:
# what fits is sent when the receiver reads again, what does not is counted and
# dropped, and the node's own traffic log is not held up (measured 26-10-12).
# About 800 bytes a record on disk, so 1 GiB holds some 1.3 million (B288).
#
DEFAULT_DISK_MIB = 1024
MIN_DISK_MIB = 64
MAX_DISK_MIB = 65536
#
# The memory ring's size before B286. Still read, so a cluster.yaml written
# then is not refused, and range-checked as it was; it no longer sizes
# anything, and the next save writes `disk_mib` instead.
#
LEGACY_MIN_BUFFER_KIB = 64
LEGACY_MAX_BUFFER_KIB = 65536
MAX_SOURCES = 32


@dataclass(frozen=True, slots=True)
class LogTarget:
    """One receiver of the traffic log, as syslog over TCP (RFC 5424)."""

    name: str
    #
    # An address and never a name: what the nodes send to must not depend on
    # their resolver at the moment rsyslog starts.
    #
    address: str
    port: int
    disk_mib: int = DEFAULT_DISK_MIB
    tls: bool = False


@dataclass(frozen=True, slots=True)
class Metrics:
    """HAProxy's Prometheus exporter, on every address of both nodes."""

    port: int
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Peers:
    """The nodes share their stick tables over this port (B270).

    What is shared is the counters the generated tables keep - the abuse
    brake's and the rate limits' - so they survive a failover, and a reload
    while another node is up: the reloaded node takes them back from it within
    seconds (measured on 3.4.6; alone, it starts from zero).
    The port has to be open between the nodes, both ways, and nowhere else
    needs it; that firewall is the operator's, which is why this is off until
    somebody turns it on.
    """

    port: int


DEFAULT_ACME_PORT = 80


@dataclass(frozen=True, slots=True)
class AcmeChallenge:
    """Where the HTTP-01 challenge path is sent: the manager's webroot (PL17).

    An address and never a name: HAProxy resolves nothing without a resolvers
    section, so a name would only fail at the nodes' next reload.
    """

    address: str
    port: int = DEFAULT_ACME_PORT


@dataclass(frozen=True, slots=True)
class ClusterSettings:
    log_targets: tuple[LogTarget, ...] = ()
    metrics: Metrics | None = None
    peers: Peers | None = None
    acme_challenge: AcmeChallenge | None = None
    #
    # Sources whose answered requests are not logged (B291): a monitor asking
    # every service once a minute. By the connection's address, never by
    # anything the request says, so nobody can quiet themselves with a header;
    # and an answer of 400 or more is logged whoever asked.
    #
    not_logged_from: tuple[str, ...] = ()
    #
    # The cluster's own TLS profiles, by name (B572, B579). A VIP in
    # `managed/network.yaml` names one; the generator, which reads both files,
    # refuses a name neither the built-in three nor these have.
    #
    tls_profiles: tuple[TlsProfile, ...] = ()

    def profiles(self) -> dict[str, TlsProfile]:
        """The cluster's own profiles by name."""

        return {profile.name: profile for profile in self.tls_profiles}


NOTHING = ClusterSettings()


def _mapping(raw: Any, where: str) -> dict[str, Any]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    return raw


def _only(raw: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise ConfigError(
            f"{where} has unknown {labels.noun(len(unknown), 'field')}: {', '.join(unknown)}"
        )


def _port(raw: Any, where: str) -> int:
    if type(raw) is not int or not 1 <= raw <= 65535:
        raise ConfigError(f"{where} must be a port from 1 to 65535")
    return raw


def _address(raw: Any, where: str) -> str:
    if not isinstance(raw, str):
        raise ConfigError(f"{where} must be an IP address")
    try:
        return str(address_ranges.plain_address(raw))
    except ValueError as exc:
        raise ConfigError(f"{where} must be an IP address, not a name: {raw!r}") from exc


def _source(raw: Any, where: str) -> str:
    if not isinstance(raw, str):
        raise ConfigError(f"{where} must be an address or a network")
    if address_ranges.has_host_bits(raw):
        raise ConfigError(f"{where} contains {raw}: {address_ranges.HOST_BITS}")
    try:
        return str(address_ranges.plain_network(raw, strict=True))
    except ValueError as exc:
        raise ConfigError(f"{where} is not an address or a network: {raw!r}") from exc


def _target(name: Any, raw: Any) -> LogTarget:
    where = f"{LOCATION} log_targets.{name}"
    if not isinstance(name, str) or not TARGET_NAME.fullmatch(name):
        raise ConfigError(
            f"{LOCATION} log target {name!r} must be a lowercase letter followed by up to 23 "
            "lowercase letters, digits or hyphens"
        )
    entry = _mapping(raw, where)
    _only(entry, {"address", "port", "disk_mib", "buffer_kib", "tls"}, where)
    disk_mib = entry.get("disk_mib", DEFAULT_DISK_MIB)
    if type(disk_mib) is not int or not MIN_DISK_MIB <= disk_mib <= MAX_DISK_MIB:
        raise ConfigError(
            f"{where}.disk_mib must be a whole number from {MIN_DISK_MIB} to {MAX_DISK_MIB}"
        )
    if "buffer_kib" in entry:
        legacy = entry["buffer_kib"]
        if type(legacy) is not int or not LEGACY_MIN_BUFFER_KIB <= legacy <= LEGACY_MAX_BUFFER_KIB:
            raise ConfigError(
                f"{where}.buffer_kib must be a whole number from {LEGACY_MIN_BUFFER_KIB} to "
                f"{LEGACY_MAX_BUFFER_KIB}; it no longer sizes anything, use disk_mib"
            )
    tls = entry.get("tls", False)
    if type(tls) is not bool:
        raise ConfigError(f"{where}.tls must be true or false")
    return LogTarget(
        name=name,
        address=_address(entry.get("address"), f"{where}.address"),
        port=_port(entry.get("port"), f"{where}.port"),
        disk_mib=disk_mib,
        tls=tls,
    )


def _metrics(raw: Any) -> Metrics | None:
    if raw is None:
        return None
    where = f"{LOCATION} metrics"
    entry = _mapping(raw, where)
    _only(entry, {"port", "sources"}, where)
    sources = entry.get("sources")
    #
    # Required and never empty. An exporter nobody may reach is not a setting
    # anyone meant, and one everybody may reach is a choice somebody has to
    # write down as 0.0.0.0/0.
    #
    if not isinstance(sources, list) or not sources:
        raise ConfigError(f"{where}.sources must list at least one address or network")
    if len(sources) > MAX_SOURCES:
        raise ConfigError(f"{where}.sources lists more than {MAX_SOURCES}")
    parsed = tuple(_source(value, f"{where}.sources") for value in sources)
    if len(set(parsed)) != len(parsed):
        raise ConfigError(f"{where}.sources lists the same network twice")
    return Metrics(port=_port(entry.get("port"), f"{where}.port"), sources=parsed)


def _peers(raw: Any) -> Peers | None:
    if raw is None:
        return None
    where = f"{LOCATION} peers"
    entry = _mapping(raw, where)
    _only(entry, {"port"}, where)
    return Peers(port=_port(entry.get("port"), f"{where}.port"))


def _acme_challenge(raw: Any) -> AcmeChallenge | None:
    if raw is None:
        return None
    where = f"{LOCATION} acme_challenge"
    entry = _mapping(raw, where)
    _only(entry, {"address", "port"}, where)
    return AcmeChallenge(
        address=_address(entry.get("address"), f"{where}.address"),
        port=_port(entry.get("port", DEFAULT_ACME_PORT), f"{where}.port"),
    )


def _not_logged_from(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    where = f"{LOCATION} not_logged_from"
    if not isinstance(raw, list):
        raise ConfigError(f"{where} must list addresses or networks")
    if len(raw) > MAX_SOURCES:
        raise ConfigError(f"{where} lists more than {MAX_SOURCES}")
    parsed = tuple(_source(value, where) for value in raw)
    if len(set(parsed)) != len(parsed):
        raise ConfigError(f"{where} lists the same network twice")
    return parsed


def _catalogue_list(raw: Any, catalogue: tuple[str, ...], where: str, what: str) -> tuple[str, ...]:
    """Names from a fixed catalogue, at least one, in the catalogue's order."""

    if not isinstance(raw, list) or not raw:
        raise ConfigError(f"{where} must list at least one {what}")
    unknown = sorted({str(value) for value in raw if value not in catalogue})
    if unknown:
        raise ConfigError(
            f"{where} names {what}s this version does not offer: {', '.join(unknown)}"
        )
    if len(set(raw)) != len(raw):
        raise ConfigError(f"{where} lists the same {what} twice")
    return tuple(name for name in catalogue if name in raw)


def _description(raw: Any, where: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str) or len(raw) > MAX_DESCRIPTION:
        raise ConfigError(f"{where} must be text of at most {MAX_DESCRIPTION} characters")
    if any(not character.isprintable() for character in raw):
        raise ConfigError(f"{where} must be one line of printable text")
    return raw


def _tls_profile(name: Any, raw: Any) -> TlsProfile:
    where = f"{LOCATION} tls_profiles.{name}"
    if not isinstance(name, str) or not PROFILE_NAME.fullmatch(name):
        raise ConfigError(
            f"{LOCATION} TLS profile {name!r} must be a lowercase letter followed by up to 31 "
            "lowercase letters, digits or hyphens"
        )
    if name in TLS_POLICY_NAMES:
        raise ConfigError(
            f"{LOCATION} TLS profile {name} has the name of a built-in policy; choose another"
        )
    entry = _mapping(raw, where)
    _only(entry, {"description", "versions", "tls13_suites", "tls12_ciphers", "curves"}, where)
    versions = entry.get("versions")
    if not isinstance(versions, str) or versions not in VERSIONS:
        raise ConfigError(f"{where}.versions must be one of: {', '.join(VERSIONS)}")
    floor, ceiling = VERSIONS[versions]
    #
    # A list the versions do not use is refused rather than dropped: a file
    # that names TLS 1.2 ciphers for a profile that is TLS 1.3 only says one
    # thing and would do another.
    #
    suites: tuple[str, ...] = ()
    if ceiling is None:
        suites = _catalogue_list(
            entry.get("tls13_suites"), TLS_1_3_SUITE_NAMES, f"{where}.tls13_suites", "TLS 1.3 suite"
        )
    elif "tls13_suites" in entry:
        raise ConfigError(f"{where}.tls13_suites is given, but the profile is TLS 1.2 only")
    ciphers: tuple[str, ...] = ()
    if floor == "TLSv1.2":
        ciphers = _catalogue_list(
            entry.get("tls12_ciphers"),
            TLS_1_2_CIPHER_NAMES,
            f"{where}.tls12_ciphers",
            "TLS 1.2 cipher",
        )
    elif "tls12_ciphers" in entry:
        raise ConfigError(f"{where}.tls12_ciphers is given, but the profile is TLS 1.3 only")
    curves = (
        None
        if entry.get("curves") is None
        else _catalogue_list(entry["curves"], CURVE_NAMES, f"{where}.curves", "curve")
    )
    return TlsProfile(
        name=name,
        versions=versions,
        tls13_suites=suites,
        tls12_ciphers=ciphers,
        curves=curves,
        description=_description(entry.get("description"), f"{where}.description"),
    )


def _tls_profiles(raw: Any) -> tuple[TlsProfile, ...]:
    entries = _mapping(raw, f"{LOCATION} tls_profiles")
    if len(entries) > MAX_PROFILES:
        raise ConfigError(f"{LOCATION} names more than {MAX_PROFILES} TLS profiles")
    return tuple(_tls_profile(name, entries[name]) for name in sorted(entries, key=str))


def profiles_document(raw: Any) -> dict[str, dict[str, Any]]:
    """A reading's `tls_profiles` list as the file writes the profiles, for the parser to judge.

    The one way back from what `document_result` reports to the file: the
    export and every page that saves the settings and does not edit the
    profiles carry them over through here, so none of them drops them (B579).
    An empty list is left out, as the file leaves out a list its versions do
    not use.
    """

    if raw is None:
        return {}
    if not isinstance(raw, list):
        raise ConfigError(f"{LOCATION} tls_profiles must be a list of profiles")
    document: dict[str, dict[str, Any]] = {}
    for entry in raw:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("name"), str):
            raise ConfigError(f"{LOCATION} tls_profiles has an entry without a name")
        name = entry["name"]
        if name in document:
            raise ConfigError(f"{LOCATION} tls_profiles names {name} twice")
        document[name] = {
            key: entry[key]
            for key in ("description", "versions", "tls13_suites", "tls12_ciphers", "curves")
            if entry.get(key) not in (None, "", [])
        }
    return document


def profiles_from_result(result: Any) -> tuple[TlsProfile, ...]:
    """The profiles a reading reports, checked by the parser as a file's would be."""

    raw = result.get("tls_profiles") if isinstance(result, Mapping) else None
    return _tls_profiles(profiles_document(raw))


def load_mapping(raw: Any) -> ClusterSettings:
    """Apply the schema to already-decoded, untrusted YAML."""

    document = _mapping(raw, LOCATION)
    _only(
        document,
        {"log_targets", "not_logged_from", "metrics", "peers", "acme_challenge", "tls_profiles"},
        LOCATION,
    )
    targets_raw = _mapping(document.get("log_targets"), f"{LOCATION} log_targets")
    if len(targets_raw) > MAX_TARGETS:
        raise ConfigError(f"{LOCATION} names more than {MAX_TARGETS} log targets")
    targets = tuple(_target(name, targets_raw[name]) for name in sorted(targets_raw, key=str))
    endpoints = [(target.address, target.port) for target in targets]
    if len(set(endpoints)) != len(endpoints):
        #
        # Two rings to one receiver would send every record twice.
        #
        raise ConfigError(f"{LOCATION} names the same address and port for two log targets")
    metrics = _metrics(document.get("metrics"))
    peers = _peers(document.get("peers"))
    if metrics is not None and peers is not None and metrics.port == peers.port:
        raise ConfigError(f"{LOCATION} names the same port for metrics and peers")
    return ClusterSettings(
        log_targets=targets,
        metrics=metrics,
        peers=peers,
        acme_challenge=_acme_challenge(document.get("acme_challenge")),
        not_logged_from=_not_logged_from(document.get("not_logged_from")),
        tls_profiles=_tls_profiles(document.get("tls_profiles")),
    )


def load_document(document: bytes | None) -> ClusterSettings:
    """Parse one untrusted document exactly as a published tree does; None is nothing."""

    if document is None:
        return NOTHING
    if len(document) > MAX_BYTES:
        raise ConfigError(f"{LOCATION} exceeds the {MAX_BYTES} byte size limit")
    try:
        parsed: Any = safe_yaml.load(document.decode("utf-8"))
    except (UnicodeError, yaml.YAMLError) as exc:
        raise ConfigError(f"{LOCATION}: {safe_yaml.failure(exc)}") from exc
    return load_mapping(parsed)


def dump_document(settings: ClusterSettings) -> bytes:
    """The canonical YAML, so a version diff shows what changed and nothing else."""

    document: dict[str, object] = {}
    if settings.log_targets:
        document["log_targets"] = {
            target.name: {
                "address": target.address,
                "port": target.port,
                "disk_mib": target.disk_mib,
                "tls": target.tls,
            }
            for target in sorted(settings.log_targets, key=lambda target: target.name)
        }
    if settings.not_logged_from:
        document["not_logged_from"] = list(settings.not_logged_from)
    if settings.metrics is not None:
        document["metrics"] = {
            "port": settings.metrics.port,
            "sources": list(settings.metrics.sources),
        }
    if settings.peers is not None:
        document["peers"] = {"port": settings.peers.port}
    if settings.acme_challenge is not None:
        document["acme_challenge"] = {
            "address": settings.acme_challenge.address,
            "port": settings.acme_challenge.port,
        }
    if settings.tls_profiles:
        document["tls_profiles"] = {
            profile.name: _profile_entry(profile)
            for profile in sorted(settings.tls_profiles, key=lambda profile: profile.name)
        }
    return yaml.safe_dump(document, sort_keys=False, default_flow_style=False).encode("utf-8")


def _profile_entry(profile: TlsProfile) -> dict[str, object]:
    """One profile as the file writes it: only the lists its versions use."""

    entry: dict[str, object] = {}
    if profile.description:
        entry["description"] = profile.description
    entry["versions"] = profile.versions
    if profile.speaks_tls13:
        entry["tls13_suites"] = list(profile.tls13_suites)
    if profile.speaks_tls12:
        entry["tls12_ciphers"] = list(profile.tls12_ciphers)
    if profile.curves is not None:
        entry["curves"] = list(profile.curves)
    return entry


def document_result(settings: ClusterSettings) -> dict[str, object]:
    """The settings as a helper reports them: the same fields as the file."""

    return {
        "log_targets": [
            {
                "name": target.name,
                "address": target.address,
                "port": target.port,
                "disk_mib": target.disk_mib,
                "tls": target.tls,
            }
            for target in settings.log_targets
        ],
        "not_logged_from": list(settings.not_logged_from),
        "metrics": (
            None
            if settings.metrics is None
            else {"port": settings.metrics.port, "sources": list(settings.metrics.sources)}
        ),
        "peers": None if settings.peers is None else {"port": settings.peers.port},
        "acme_challenge": (
            None
            if settings.acme_challenge is None
            else {
                "address": settings.acme_challenge.address,
                "port": settings.acme_challenge.port,
            }
        ),
        "tls_profiles": [
            {
                "name": profile.name,
                "description": profile.description,
                "versions": profile.versions,
                "tls13_suites": list(profile.tls13_suites),
                "tls12_ciphers": list(profile.tls12_ciphers),
                "curves": None if profile.curves is None else list(profile.curves),
            }
            for profile in settings.tls_profiles
        ],
    }
