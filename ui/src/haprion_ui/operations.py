"""Turning a queued job into the exact command that performs it.

The interface never builds a request envelope of its own. Each write operation's
envelope is built by the engine module that owns it - the same function the
command line calls - because the helper validates the envelope strictly and two
constructions of one request drift apart in ways that look correct on both
sides. This module is the lookup and the payload check, and nothing else.

The payload check is an allowlist. A job's payload arrives from a form and has
been sitting in a table since; by the time a worker reads it, the only honest
assumption is that it may say anything. A key nobody expected is refused rather
than ignored, because ignoring it silently performs a different operation from
the one that was asked for.
"""

from __future__ import annotations

import base64
import binascii
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from haprion import (
    backup_schedule_write,
    blocklist_store,
    blocklists,
    cert_issue,
    cert_request_state,
    cert_upload,
    dns_profiles,
    ndes_profiles,
    node_enrollment,
    path_lists,
    vpatch_store,
)
from haprion.cert_receiver import SECRET_HASH
from haprion.cli import (
    backup_job_ask,
    backup_job_helper,
    bmc_helper,
    bmc_install_ask,
    cert_delete_helper,
    cert_deploy,
    cert_issue_helper,
    cert_publish_helper,
    cert_receiver_ask,
    cert_receiver_helper,
    cert_request_helper,
    cert_scep_helper,
    cert_target_helper,
    changes_publish,
    deploy,
    node_ask,
    node_helper,
    node_restore_ask,
    node_restore_helper,
    revert,
    server_state_helper,
    vpatch_apply_helper,
)
from haprion.config import (
    CERTIFICATE_ID,
    RECEIVER_FORMATS,
    RECEIVER_ID,
    RECEIVER_TRANSPORTS,
    receiver_id_names_a_bmc,
)
from haprion.proxy_model import NAME, PATH_LIST_NAME
from haprion.server_state import MAX_ADDRESSES, MAX_SERVERS, STATES, UNBLOCK_OPERATION
from haprion.version_history import UnfitName, trailer_name

from haprion_ui import execution

# The installation key's identifier as `dns_profile_keys.key_id_of` makes it.
KEY_ID = re.compile(r"^[0-9a-f]{16}$")
#
# The handwritten reading's fingerprint (B529), as `changes_publish` takes it.
#
HANDWRITTEN_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")
#
# The longest backend name the objects helper may report (its schema's bound).
#
MAX_BACKEND_NAME = 128


def _backend_name(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= MAX_BACKEND_NAME


#
# How long an operation may run before the worker stops it. Deliberately
# generous: a deploy reaches every node in the cluster over SSH, and a timeout
# that fires during normal work would turn a slow day into an `unknown` job.
#
TIMEOUT_SECONDS = 900.0

#
# A certificate job holds a certbot run inside it, and that run's own budget
# follows the slowest DNS provider's propagation wait (`cert_issue`). The
# worker has to outlast it with room for the publish and the rollout after it,
# or it stops a job that is still doing exactly what it was asked.
#
CERT_TIMEOUT_SECONDS = float(cert_issue.longest_certbot_timeout()) + TIMEOUT_SECONDS

#
# `-n` because a worker has no terminal to answer a password prompt with, and
# `--` so a helper path could never be read as an option. The paths themselves
# come from the engine modules rather than being written again here. The
# worker's check before a run reads the same pair (`execution.sudo_refusal`).
#
SUDO_FLAGS = execution.SUDO_FLAGS

#
# The receiver client runs in this service's own venv, as this account: the
# interpreter that runs the worker also has `haprion`, and `-m` names the
# module rather than a script whose path would have to be found. What it talks
# to is root, on the other side of a socket (B163).
#
RECEIVER_CLIENT = (sys.executable, "-m", cert_receiver_ask.__name__)
NODE_CLIENT = (sys.executable, "-m", node_ask.__name__)
DEFINITION_FIELDS = (
    "join_keys",
    "display_name",
    "vip",
    "node_path",
    "default_certificate",
    "blocks",
    "hosts",
    "address_prefix",
    "address_interface",
)
BACKUP_CLIENT = (sys.executable, "-m", backup_job_ask.__name__)
BMC_CLIENT = (sys.executable, "-m", bmc_install_ask.__name__)
#
# A BMC install: its client waits 610 s for the helper's unit, which ends at
# 600 s; the job's bound is the longest of the three, so what the job records
# is the client's sentence and never the worker's own timeout.
#
BMC_TIMEOUT_SECONDS = bmc_install_ask.TIMEOUT_SECONDS + 10.0
RESTORE_CLIENT = (sys.executable, "-m", node_restore_ask.__name__)


class UnknownOperation(Exception):
    """The job asks for something this worker does not know how to run."""


class BadPayload(Exception):
    """The payload is not what this operation accepts.

    Refused before anything runs. A payload that cannot be understood is not a
    reason to run the operation with defaults - the defaults are not what was
    asked for.
    """


@dataclass(frozen=True, slots=True)
class Prepared:
    """One command, ready to run: its argv and the envelope for its stdin.

    `lifeline` has to travel with the request rather than being decided by the
    runner, because the two ends must agree exactly. A caller that holds the
    pipe open for a helper that is not watching it leaves that helper blocked on
    a read for input that will never come - which is not a slow operation but a
    stopped one.
    """

    argv: tuple[str, ...]
    request: str
    lifeline: bool = False
    timeout_seconds: float = TIMEOUT_SECONDS


def _flag(payload: Mapping[str, Any], name: str, *, default: bool) -> bool:
    value = payload.get(name, default)
    if not isinstance(value, bool):
        raise BadPayload(f"{name} must be true or false")
    return value


def _only(payload: Mapping[str, Any], *allowed: str) -> None:
    unexpected = sorted(set(payload) - set(allowed))
    if unexpected:
        raise BadPayload(f"unexpected parameters: {', '.join(unexpected)}")


def _restore(
    operation: str, cluster: str, request_id: UUID, payload: Mapping[str, Any]
) -> Prepared:
    """One of the five restore jobs, checked by the helper's own parameter check.

    The same `validate` the root helper and the command line run, so a payload
    the web built cannot pass here and be refused there, or the other way round.
    """

    _only(
        payload,
        *node_restore_helper.KEYS[operation],
        *node_restore_helper.OPTIONAL[operation],
    )
    try:
        request = node_restore_helper.build_request(
            operation, cluster, str(request_id), dict(payload)
        )
    except node_restore_helper.ParameterProblem as exc:
        raise BadPayload(str(exc)) from exc
    return Prepared(argv=RESTORE_CLIENT, request=request)


def _targets(
    payload: Mapping[str, Any], *, interface: bool = False, exportable: bool = False
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The two target lists, checked here as well as in the helper.

    Both ends check them for the reason this module's docstring gives: a payload
    has been sitting in a table since a form built it. This end refuses with a
    sentence the page can show; the helper's own refusal would arrive as a failed
    job instead, after the operation had been queued and claimed.
    """

    lists = []
    for name in ("clusters", "receivers"):
        value = payload.get(name, [])
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise BadPayload(f"{name} must be a list of identifiers")
        lists.append(tuple(value))
    #
    # The manager's own interface certificate (B188) is the one that has no
    # targets: it is published to nginx. Neither rule bends for the other.
    #
    if interface and (lists[0] or lists[1]):
        raise BadPayload("the interface certificate has no targets")
    #
    # Nor has an exportable one (B255): its key may be downloaded, so nothing
    # this installation serves is ever given it. One receiver it may name, the
    # BMC it is for (B538, pass Å); the helper reads the registry and refuses
    # one that is not a BMC.
    #
    if exportable and (lists[0] or len(lists[1]) > 1 or interface):
        raise BadPayload("an exportable certificate has no targets, or the one BMC it is for")
    if not interface and not exportable and not lists[0] and not lists[1]:
        raise BadPayload("at least one target (cluster or receiver) is required")
    return lists[0], lists[1]


def _formats(payload: Mapping[str, Any], receivers: tuple[str, ...]) -> dict[str, str]:
    """How each chosen receiver is written (B159), checked like the targets are.

    An object beside `receivers`, `{receiver_id: "pem" | "pkcs12"}`, and only
    for receivers the payload names: a format for a receiver the request does
    not have is a request that disagrees with itself, refused here with a
    sentence rather than in the helper as a failed job.
    """

    raw = payload.get("formats")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise BadPayload("formats must be an object of receiver to format")
    checked: dict[str, str] = {}
    for receiver_id, form in raw.items():
        if receiver_id not in receivers:
            raise BadPayload(f"formats names {receiver_id!r}, which is not a chosen receiver")
        if form not in RECEIVER_FORMATS:
            raise BadPayload(f"the format for {receiver_id} must be pem or pkcs12")
        checked[str(receiver_id)] = str(form)
    return checked


#
# Every operation `prepare` builds a command for - the one list the queue's
# check constraint, the worker's outcomes, the schemas and the jobs page's
# labels are held to (review 2026-10-22, 6-6, 2-2). The tests found them by a
# regular expression over this file, which did not see `dynamic_unblock`.
#
OPERATIONS = frozenset(
    {
        "backup_run",
        "backup_schedule",
        "blocklist_apply",
        "bmc_install",
        "cert_delete",
        "cert_deploy",
        "cert_import",
        "cert_issue",
        "cert_publish",
        "cert_receiver",
        "cert_request",
        "cert_scep",
        "cert_target",
        "changes_publish",
        "cluster_define",
        "cluster_node",
        "deploy",
        "dns_profile_apply",
        "dynamic_unblock",
        "ndes_profile_apply",
        "node_restore",
        "node_restore_discard",
        "node_restore_prepare",
        "node_restore_preview",
        "node_restore_status",
        "path_list_apply",
        "revert",
        "server_state",
        "vpatch_apply",
    }
)

CERTIFICATE_OPERATIONS = frozenset(
    {
        "blocklist_apply",
        "bmc_install",
        "path_list_apply",
        "cert_issue",
        "cert_publish",
        "cert_target",
        "dns_profile_apply",
        "ndes_profile_apply",
        "cert_delete",
        "cert_scep",
        "cert_receiver",
        "cert_import",
        "cert_request",
        "vpatch_apply",
    }
)

#
# The helper takes at most this many in one request (`cert_job.MAX_TARGETS`),
# and a bulk cleanup that wants more is two jobs, which the page says.
#
MAX_DELETE_BATCH = 32


@dataclass(frozen=True, slots=True)
class SealedProfileRow:
    """What `prepare` needs from a profile row to build the apply request.

    Mirrors `db.SealedProfile` without importing it: this module knows
    operations, not the database, and the worker hands the lookup in.
    """

    id: str
    provider_id: str
    schema_version: int
    key_id: str
    revision: int
    ciphertext: bytes


ProfileLookup = Callable[[str], SealedProfileRow | None]


@dataclass(frozen=True)
class BlocklistRow:
    """What `prepare` needs from a blocklist row (B500); the box is read, never queued."""

    name: str
    revision: int
    url: str
    every_hours: int
    auth: str
    username: str
    description: str
    excepts: tuple[str, ...]
    key_id: str | None
    ciphertext: bytes | None
    secret_revision: int
    """The revision the box was last sealed at; `revision` may be ahead of it."""


BlocklistLookup = Callable[[str], BlocklistRow | None]


@dataclass(frozen=True)
class PathListRow:
    """What `prepare` needs from a path list row (B532)."""

    name: str
    revision: int
    description: str
    paths: tuple[str, ...]
    match: str = "prefix"


PathListLookup = Callable[[str], PathListRow | None]

#
# Which of the named certificates a draft still names, as certificate ID to
# `cluster/object` rows. The web asks its own database and hands the answer
# in when it queues; the worker does not, because the worker holds no grant
# on `proxy_draft` (user-manual.md: it publishes from the payload, never
# from the table) - a run-time check from the worker was tried on
# 2026-09-13 and took the whole process down with `InsufficientPrivilege`.
# So the last look at the drafts is the moment of queueing, and a draft
# written after that names a certificate that may already be gone; its
# publish then fails on a missing file, which is recoverable, where a worker
# that can read drafts is not the privilege model.
#
DraftReferences = Callable[[tuple[str, ...]], Mapping[str, tuple[str, ...]]]


def _certificate_operation(
    *,
    operation: str,
    request_id: UUID,
    payload: Mapping[str, Any],
    profile_lookup: ProfileLookup | None,
    draft_references: DraftReferences | None,
    blocklist_lookup: BlocklistLookup | None = None,
    path_list_lookup: PathListLookup | None = None,
) -> Prepared:
    """The three operations scoped by certificate rather than by cluster.

    Split out so `prepare` can return here before it requires a cluster, which
    is what lets the rest of it treat one as present rather than checking for it
    in every branch.

    None of the three takes a lifeline. The worker holds stdin open for helpers
    that can be stopped at a checkpoint, and these three have no such point: a
    certbot run is one external call, and abandoning a publish halfway would
    leave a target holding a file the registry says came from a run that did not
    finish. They are short - C3 measured the whole of an issue at 21 seconds -
    so the lease outlives them.
    """

    if operation == "cert_issue":
        _only(
            payload,
            "domain",
            "names",
            "method",
            "dns_profile",
            "clusters",
            "receivers",
            "formats",
            "renew",
            "interface",
            "exportable",
        )
        domain = payload.get("domain")
        if not isinstance(domain, str) or not domain:
            raise BadPayload("domain must be a non-empty string")
        if _flag(payload, "renew", default=False):
            #
            # The round again for a lineage the registry holds (C9c): the
            # name and nothing else, because the helper reads the lineage's
            # names, challenge and targets where they already are.
            #
            _only(payload, "domain", "renew")
            if not CERTIFICATE_ID.fullmatch(domain):
                raise BadPayload("domain must be a certificate ID")
            return Prepared(
                argv=(cert_issue_helper.SUDO, *SUDO_FLAGS, cert_issue_helper.HELPER),
                request=cert_issue_helper.build_request(
                    str(request_id), domain=domain, method="", renew=True
                ),
                timeout_seconds=CERT_TIMEOUT_SECONDS,
            )
        method = payload.get("method")
        #
        # Named here rather than passed through, so an unknown method is a
        # sentence on the form rather than a certbot invocation that fails.
        # The helper checks it again against the engine's own list.
        #
        if method not in {"dns-01", "http-01"}:
            raise BadPayload("method must be dns-01 or http-01")
        dns_profile_value = payload.get("dns_profile")
        dns_profile = None
        if dns_profile_value is not None:
            try:
                dns_profile = dns_profiles.check_profile_id(dns_profile_value)
            except dns_profiles.ProfileError as exc:
                raise BadPayload(str(exc)) from exc
            if method != "dns-01":
                raise BadPayload("dns_profile belongs to dns-01 only")
        names = payload.get("names", [])
        if not isinstance(names, list) or not all(isinstance(name, str) and name for name in names):
            raise BadPayload("names must be a list of DNS names")
        interface = _flag(payload, "interface", default=False)
        exportable = _flag(payload, "exportable", default=False)
        if exportable and any(name.startswith("*.") for name in (domain, *names)):
            raise BadPayload("an exportable certificate has no wildcard name")
        clusters, receivers = _targets(payload, interface=interface, exportable=exportable)
        formats = _formats(payload, receivers)
        return Prepared(
            argv=(cert_issue_helper.SUDO, *SUDO_FLAGS, cert_issue_helper.HELPER),
            request=cert_issue_helper.build_request(
                str(request_id),
                domain=domain,
                names=tuple(names),
                method=method,
                clusters=clusters,
                receivers=receivers,
                dns_profile=dns_profile,
                formats=formats,
                interface=interface,
                exportable=exportable,
            ),
            timeout_seconds=CERT_TIMEOUT_SECONDS,
        )

    if operation == "cert_scep":
        _only(
            payload,
            "id",
            "profile",
            "domains",
            "clusters",
            "receivers",
            "formats",
            "resume",
            "interface",
            "exportable",
            "action",
        )
        certificate_id = payload.get("id")
        if not isinstance(certificate_id, str) or not CERTIFICATE_ID.fullmatch(certificate_id):
            raise BadPayload("id must be a certificate ID")
        #
        # An abandon names the certificate and nothing else, as the terminal
        # command's --abandon does (B388).
        #
        if "action" in payload:
            if payload["action"] != "abandon":
                raise BadPayload("action must be abandon")
            _only(payload, "id", "action")
            return Prepared(
                argv=(cert_scep_helper.SUDO, *SUDO_FLAGS, cert_scep_helper.HELPER),
                request=cert_scep_helper.build_request(
                    str(request_id),
                    certificate_id=certificate_id,
                    profile_id="",
                    domains=(),
                    abandon=True,
                ),
            )
        resume = _flag(payload, "resume", default=False)
        #
        # A resume names the certificate and nothing else: the request's own
        # root-only record holds the profile, the names and the targets it
        # was made with, and the helper refuses a resume that disagrees.
        #
        if resume:
            _only(payload, "id", "resume")
            return Prepared(
                argv=(cert_scep_helper.SUDO, *SUDO_FLAGS, cert_scep_helper.HELPER),
                request=cert_scep_helper.build_request(
                    str(request_id),
                    certificate_id=certificate_id,
                    profile_id="",
                    domains=(),
                    resume=True,
                ),
            )
        try:
            profile_id = dns_profiles.check_profile_id(payload.get("profile"))
        except dns_profiles.ProfileError as exc:
            raise BadPayload(str(exc)) from exc
        domains = payload.get("domains")
        if (
            not isinstance(domains, list)
            or not domains
            or not all(isinstance(name, str) and name for name in domains)
        ):
            raise BadPayload("domains must be a non-empty list of DNS names")
        if domains[0].startswith("*."):
            raise BadPayload("the first name is the CN and cannot be a wildcard")
        interface = _flag(payload, "interface", default=False)
        exportable = _flag(payload, "exportable", default=False)
        if exportable and any(name.startswith("*.") for name in domains):
            raise BadPayload("an exportable certificate has no wildcard name")
        clusters, receivers = _targets(payload, interface=interface, exportable=exportable)
        formats = _formats(payload, receivers)
        return Prepared(
            argv=(cert_scep_helper.SUDO, *SUDO_FLAGS, cert_scep_helper.HELPER),
            request=cert_scep_helper.build_request(
                str(request_id),
                certificate_id=certificate_id,
                profile_id=profile_id,
                domains=tuple(domains),
                clusters=clusters,
                receivers=receivers,
                resume=resume,
                formats=formats,
                interface=interface,
                exportable=exportable,
            ),
        )

    if operation == "cert_import":
        #
        # The file rides sealed in the payload (B165): the web sealed it
        # against the installation's public key before the job was queued,
        # and nothing that reads the queue can open it. The ID and key ID
        # travel beside it so the helper can hold the box to the job before
        # it looks inside; a job the payload cannot name is refused here.
        #
        _only(
            payload,
            "id",
            "key_id",
            "ciphertext",
            "clusters",
            "receivers",
            "formats",
            "interface",
            "authority",
            "key",
        )
        certificate_id = payload.get("id")
        if not isinstance(certificate_id, str) or not CERTIFICATE_ID.fullmatch(certificate_id):
            raise BadPayload("id must be a certificate ID")
        #
        # A CA certificate (B276): clusters only, and from the NDES CA with no
        # file at all - root reads the file the runtime policy names.
        #
        authority = payload.get("authority")
        if authority is not None:
            if authority not in ("upload", "ndes"):
                raise BadPayload("authority must be upload or ndes")
            if payload.get("receivers") or payload.get("formats") or payload.get("interface"):
                raise BadPayload("a CA certificate goes to clusters only")
            clusters, _receivers = _targets(payload, interface=False)
            if authority == "ndes":
                if "key_id" in payload or "ciphertext" in payload:
                    raise BadPayload("the NDES CA carries no file")
                return Prepared(
                    argv=(cert_upload.SUDO, *SUDO_FLAGS, cert_upload.HELPER),
                    request=cert_upload.build_request(
                        str(request_id),
                        certificate_id=certificate_id,
                        clusters=clusters,
                        authority="ndes",
                    ),
                )
        key_id = payload.get("key_id")
        if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
            raise BadPayload("key_id must be a key ID")
        encoded = payload.get("ciphertext")
        if not isinstance(encoded, str) or len(encoded) > cert_upload.MAX_CIPHERTEXT * 2:
            raise BadPayload("ciphertext must be base64")
        try:
            ciphertext = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise BadPayload("ciphertext must be base64") from exc
        if not ciphertext or len(ciphertext) > cert_upload.MAX_CIPHERTEXT:
            raise BadPayload("ciphertext is empty or larger than an upload can be")
        interface = _flag(payload, "interface", default=False)
        clusters, receivers = _targets(payload, interface=interface)
        formats = _formats(payload, receivers)
        #
        # A row's upload keeps the key the manager holds (review 26-10-24,
        # 09-07): the helper refuses a file that brings one.
        #
        keep = payload.get("key")
        if keep not in (None, "keep") or (keep is not None and authority is not None):
            raise BadPayload("key may only be keep, for a certificate")
        return Prepared(
            argv=(cert_upload.SUDO, *SUDO_FLAGS, cert_upload.HELPER),
            request=cert_upload.build_request(
                str(request_id),
                certificate_id=certificate_id,
                key_id=key_id,
                ciphertext=ciphertext,
                clusters=clusters,
                receivers=receivers,
                formats=formats,
                interface=interface,
                authority=authority if isinstance(authority, str) else None,
                keep_key=keep == "keep",
            ),
        )

    if operation == "cert_request":
        #
        # A key made on the manager and a CSR for somebody else to sign
        # (C9b): the names, the key type from the short list, the targets.
        # Nothing secret rides in the payload, and nothing secret comes
        # back - the envelope carries the CSR.
        #
        _only(payload, "id", "domains", "key_type", "clusters", "receivers", "formats", "interface")
        certificate_id = payload.get("id")
        if not isinstance(certificate_id, str) or not CERTIFICATE_ID.fullmatch(certificate_id):
            raise BadPayload("id must be a certificate ID")
        domains = payload.get("domains")
        if (
            not isinstance(domains, list)
            or not domains
            or not all(isinstance(name, str) and name for name in domains)
        ):
            raise BadPayload("domains must be a non-empty list of DNS names")
        if domains[0].startswith("*."):
            raise BadPayload("the first name is the CN and cannot be a wildcard")
        key_type = payload.get("key_type", cert_request_state.DEFAULT_KEY_TYPE)
        if not isinstance(key_type, str) or key_type not in cert_request_state.KEY_TYPES:
            raise BadPayload("key_type must be one of the offered key types")
        interface = _flag(payload, "interface", default=False)
        clusters, receivers = _targets(payload, interface=interface)
        formats = _formats(payload, receivers)
        return Prepared(
            argv=(cert_request_helper.SUDO, *SUDO_FLAGS, cert_request_helper.HELPER),
            request=cert_request_helper.build_request(
                str(request_id),
                certificate_id=certificate_id,
                domains=tuple(domains),
                key_type=key_type,
                clusters=clusters,
                receivers=receivers,
                formats=formats,
                interface=interface,
            ),
        )

    if operation == "blocklist_apply":
        #
        # As a DNS profile: the payload names the list and the revision saved,
        # and the listed - with its box - is read when the job runs. A newer listed
        # is applied (the helper takes no older box); a removal applies only
        # the revision it was asked for, and the worker deletes the listed after.
        #
        # *Accept* (A3): the version held at that time is sent; no definition
        # is written, so neither the listed's box nor its fields go along.
        #
        _only(payload, "name", "revision", "remove", "accept")
        name = payload.get("name")
        revision = payload.get("revision")
        accept = payload.get("accept")
        if accept is not None and (
            not isinstance(accept, str) or not 0 < len(accept) <= 64 or "remove" in payload
        ):
            raise BadPayload("blocklist_apply's accept is the time a version was held, alone")
        if not isinstance(name, str) or not blocklists.NAME.fullmatch(name):
            raise BadPayload("blocklist_apply needs a blocklist's name")
        if type(revision) is not int or not 1 <= revision <= blocklist_store.MAX_REVISION:
            raise BadPayload("blocklist_apply needs a revision from 1 to 1 000 000")
        remove = _flag(payload, "remove", default=False)
        if blocklist_lookup is None:
            raise BadPayload("blocklist_apply needs the blocklist listed and none was offered")
        listed = blocklist_lookup(name)
        if listed is None:
            raise BadPayload(f"blocklist {name} no longer exists")
        if listed.revision < revision or (remove and listed.revision != revision):
            raise BadPayload(f"blocklist {name} is at revision {listed.revision}, not {revision}")
        if accept is not None:
            request = blocklist_store.build_request(
                str(request_id), stored=None, name=name, revision=listed.revision, accept=accept
            )
        elif remove:
            request = blocklist_store.build_request(
                str(request_id), stored=None, name=name, revision=listed.revision
            )
        else:
            try:
                definition = blocklists.definition(
                    name=listed.name,
                    url=listed.url,
                    every_hours=listed.every_hours,
                    authorization=listed.auth,
                    username=listed.username,
                    description=listed.description,
                    excepts=listed.excepts,
                )
            except ValueError as exc:
                raise BadPayload(f"blocklist {name}: {exc}") from exc
            request = blocklist_store.build_request(
                str(request_id),
                stored=definition,
                name=name,
                revision=listed.revision,
                secret_revision=listed.secret_revision,
                key_id=listed.key_id,
                ciphertext=listed.ciphertext,
            )
        return Prepared(
            argv=(dns_profiles.SUDO, *SUDO_FLAGS, blocklist_store.HELPER),
            request=request,
        )

    if operation == "vpatch_apply":
        #
        # The settings whole, or the time of a version the refresh held
        # (*Accept*) with its source, alone. A source is of a kind the engine
        # knows; the check holds it and its address to that.
        #
        _only(payload, "enabled", "every_hours", "sources", "accept", "source")
        accept, source = "", ""
        settings = None
        try:
            if "accept" in payload:
                accept, source = vpatch_store.checked_accept(payload)
            else:
                settings = vpatch_store.checked_settings(
                    payload.get("enabled"), payload.get("every_hours"), payload.get("sources")
                )
                if "source" in payload:
                    raise BadPayload("vpatch_apply's source goes with accept")
        except vpatch_store.StoreError as exc:
            raise BadPayload(f"vpatch_apply: {exc}") from exc
        return Prepared(
            argv=(vpatch_apply_helper.SUDO, *SUDO_FLAGS, vpatch_apply_helper.HELPER),
            request=vpatch_apply_helper.build_request(
                str(request_id),
                settings=settings,
                accept=accept or None,
                source=source,
            ),
        )

    if operation == "bmc_install":
        #
        # The certificate a BMC receiver carries installed on it now (B526,
        # B536, B538): *Install now*; every other install is the sweep's.
        # The BMC's ID and who asked go to the helper, which reads the
        # certificate from the registry; `certificate` is for the rows that
        # say the install runs, and is not sent. Over the worker's socket,
        # since the helper opens the account with root's key and reaches the
        # BMC over the network.
        #
        _only(payload, "id", "certificate", "by")
        receiver_id = payload.get("id")
        certificate_id = payload.get("certificate")
        by = payload.get("by")
        if not isinstance(receiver_id, str) or not receiver_id_names_a_bmc(receiver_id):
            raise BadPayload("bmc_install needs a BMC's name or address")
        if certificate_id is not None and (
            not isinstance(certificate_id, str) or not CERTIFICATE_ID.fullmatch(certificate_id)
        ):
            raise BadPayload("certificate must be a certificate ID")
        if by not in bmc_helper.INSTALLED_BY:
            raise BadPayload("by must be one of: " + ", ".join(bmc_helper.INSTALLED_BY))
        return Prepared(
            argv=BMC_CLIENT,
            request=bmc_helper.build_install_request(
                str(request_id), receiver_id=receiver_id, by=by
            ),
            timeout_seconds=BMC_TIMEOUT_SECONDS,
        )

    if operation == "path_list_apply":
        #
        # As a blocklist: the payload names the list and the revision saved,
        # and the row is read when the job runs. A newer row is applied (the
        # helper takes no older revision); a removal applies only the revision
        # it was asked for, and the worker deletes the row after.
        #
        _only(payload, "name", "revision", "remove")
        name = payload.get("name")
        revision = payload.get("revision")
        if not isinstance(name, str) or not PATH_LIST_NAME.fullmatch(name):
            raise BadPayload("path_list_apply needs a path list's name")
        if type(revision) is not int or not 1 <= revision <= path_lists.MAX_REVISION:
            raise BadPayload("path_list_apply needs a revision from 1 to 1 000 000")
        remove = _flag(payload, "remove", default=False)
        if path_list_lookup is None:
            raise BadPayload("path_list_apply needs the path list listed and none was offered")
        saved = path_list_lookup(name)
        if saved is None:
            raise BadPayload(f"path list {name} no longer exists")
        if saved.revision < revision or (remove and saved.revision != revision):
            raise BadPayload(f"path list {name} is at revision {saved.revision}, not {revision}")
        if remove:
            item = None
        else:
            try:
                item = path_lists.path_list(
                    saved.name,
                    list(saved.paths),
                    saved.description,
                    saved.revision,
                    match=saved.match,
                )
            except path_lists.PathListError as exc:
                raise BadPayload(f"path list {name}: {exc}") from exc
        return Prepared(
            argv=(dns_profiles.SUDO, *SUDO_FLAGS, path_lists.HELPER),
            request=path_lists.build_request(
                str(request_id), item=item, name=name, revision=saved.revision
            ),
        )

    if operation == "dns_profile_apply":
        #
        # The payload names the profile and the revision the person saved;
        # the box itself is read from the row at run time, never copied into
        # the queue. A row replaced between queueing and running carries a
        # higher revision, which the helper accepts (B146: never lower), so
        # the file that lands is the newest one - and a row that vanished is
        # a refusal here rather than a helper run with nothing to open.
        #
        _only(payload, "profile", "revision", "remove")
        try:
            profile_id = dns_profiles.check_profile_id(payload.get("profile"))
            revision = dns_profiles.check_revision(payload.get("revision"))
        except dns_profiles.ProfileError as exc:
            raise BadPayload(str(exc)) from exc
        remove = _flag(payload, "remove", default=False)
        if profile_lookup is None:
            raise BadPayload("dns_profile_apply needs the profile row and none was offered")
        row = profile_lookup(profile_id)
        if row is None:
            raise BadPayload(f"profile {profile_id} no longer exists")
        if row.revision < revision or (remove and row.revision != revision):
            raise BadPayload(f"profile {profile_id} is at revision {row.revision}, not {revision}")
        return Prepared(
            argv=(dns_profiles.SUDO, *SUDO_FLAGS, dns_profiles.HELPER),
            request=dns_profiles.build_request(
                str(request_id),
                profile_id=row.id,
                provider_id=row.provider_id,
                schema_version=row.schema_version,
                key_id=row.key_id,
                revision=row.revision,
                ciphertext=row.ciphertext,
                remove=remove,
            ),
        )

    if operation == "ndes_profile_apply":
        _only(payload, "profile", "revision", "remove")
        try:
            profile_id = dns_profiles.check_profile_id(payload.get("profile"))
            revision = dns_profiles.check_revision(payload.get("revision"))
        except dns_profiles.ProfileError as exc:
            raise BadPayload(str(exc)) from exc
        remove = _flag(payload, "remove", default=False)
        row = profile_lookup(profile_id) if profile_lookup is not None else None
        if (
            row is None
            or row.id != profile_id
            or row.provider_id != "ndes"
            or row.revision < revision
            or (remove and row.revision != revision)
        ):
            raise BadPayload("NDES profile row is missing, stale or has the wrong type")
        return Prepared(
            argv=(dns_profiles.SUDO, *SUDO_FLAGS, ndes_profiles.HELPER),
            request=ndes_profiles.build_request(
                str(request_id),
                profile_id=row.id,
                schema_version=row.schema_version,
                key_id=row.key_id,
                revision=row.revision,
                ciphertext=row.ciphertext,
                remove=remove,
            ),
        )

    if operation == "cert_publish":
        _only(payload, "certificates", "deploy")
        certificates = payload.get("certificates", [])
        if not isinstance(certificates, list) or not all(
            isinstance(item, str) and item for item in certificates
        ):
            raise BadPayload("certificates must be a list of certificate IDs")
        return Prepared(
            argv=(cert_publish_helper.SUDO, *SUDO_FLAGS, cert_publish_helper.HELPER),
            request=cert_publish_helper.build_request(
                str(request_id),
                certificates=tuple(certificates),
                deploy=_flag(payload, "deploy", default=True),
            ),
        )

    if operation == "cert_delete":
        #
        # A list of registered IDs and nothing else. What each one means -
        # which files, which lineage, which nodes - is the helper's to read
        # from the registry; the payload cannot name a path or a target.
        #
        _only(payload, "certificates")
        certificates = payload.get("certificates")
        if (
            not isinstance(certificates, list)
            or not certificates
            or not all(
                isinstance(item, str) and CERTIFICATE_ID.fullmatch(item) for item in certificates
            )
        ):
            raise BadPayload("certificates must be a non-empty list of certificate IDs")
        if len(certificates) > MAX_DELETE_BATCH:
            raise BadPayload(f"at most {MAX_DELETE_BATCH} certificates in one job")
        if len(set(certificates)) != len(certificates):
            raise BadPayload("certificates contains a duplicate")
        if draft_references is not None:
            referenced = draft_references(tuple(certificates))
            if referenced:
                named = "; ".join(
                    f"{certificate} by {', '.join(rows)}"
                    for certificate, rows in sorted(referenced.items())
                )
                raise BadPayload(f"a draft still names a certificate: {named}")
        return Prepared(
            argv=(cert_delete_helper.SUDO, *SUDO_FLAGS, cert_delete_helper.HELPER),
            request=cert_delete_helper.build_request(
                str(request_id), certificates=tuple(certificates)
            ),
        )

    if operation == "cert_receiver":
        #
        # One receiver and one action (B142). The transport and the pasted
        # public key, or the https allowlist, are checked for shape here; what
        # they mean - the account, the directory, the lock - is the helper's,
        # as when the operator types `haprion-cert-receiver`. The key is text
        # from the form and never a path: a helper that took a path would
        # read any file root can.
        #
        # Not through sudo (B163). The helper writes /etc - useradd, an sshd
        # drop-in, an nginx snippet - and a helper this unit starts inherits
        # its ProtectSystem=strict. So it answers on a socket from a unit of
        # its own, and what runs here is the client that carries the request
        # there and the answer back, in the same stdin/stdout shape.
        #
        # An https receiver's secret arrives as its hash (B306): the web made
        # the password, showed it once and kept it nowhere - not here, and not
        # in the job row this payload is stored in.
        #
        _only(payload, "receiver", "action", "transport", "public_key", "allow", "secret_hash")
        receiver = payload.get("receiver")
        if not isinstance(receiver, str) or not RECEIVER_ID.fullmatch(receiver):
            raise BadPayload("receiver must be a receiver ID")
        action = payload.get("action")
        if action not in {"add", "remove", "secret", "key"}:
            raise BadPayload("action must be add, remove, secret or key")
        transport = payload.get("transport")
        public_key = payload.get("public_key")
        allow_raw = payload.get("allow", [])
        hashed = payload.get("secret_hash")
        if hashed is not None and (
            not isinstance(hashed, str) or not SECRET_HASH.fullmatch(hashed)
        ):
            raise BadPayload("secret_hash must be a yescrypt hash")
        if action == "secret":
            if transport is not None or public_key is not None or allow_raw or hashed is None:
                raise BadPayload("a new secret takes the receiver and its secret_hash only")
            return Prepared(
                argv=RECEIVER_CLIENT,
                request=cert_receiver_helper.build_request(
                    str(request_id), receiver=receiver, action="secret", secret_hash=hashed
                ),
            )
        if action == "key":
            #
            # A new public key for an ssh receiver (26-10-18): the pasted line
            # and nothing else; the helper keeps the lock it was registered with.
            #
            if transport is not None or allow_raw or hashed is not None:
                raise BadPayload("a new key takes the receiver and its public_key only")
            if not isinstance(public_key, str) or not public_key.strip():
                raise BadPayload("a new key needs the public key")
            if len(public_key) > cert_receiver_helper.MAX_PUBLIC_KEY:
                raise BadPayload("the public key is too long to be one")
            return Prepared(
                argv=RECEIVER_CLIENT,
                request=cert_receiver_helper.build_request(
                    str(request_id), receiver=receiver, action="key", public_key=public_key
                ),
            )
        if action == "remove":
            if transport is not None or public_key is not None or allow_raw or hashed:
                raise BadPayload("a removal takes no transport, key, allowlist or secret")
            return Prepared(
                argv=RECEIVER_CLIENT,
                request=cert_receiver_helper.build_request(
                    str(request_id), receiver=receiver, action="remove"
                ),
            )
        if transport not in RECEIVER_TRANSPORTS:
            raise BadPayload("transport must be rsync, sftp or https")
        if not isinstance(allow_raw, list) or not all(
            isinstance(item, str) and item for item in allow_raw
        ):
            raise BadPayload("allow must be a list of addresses or networks")
        allow = tuple(allow_raw)
        if transport == "https":
            if public_key is not None:
                raise BadPayload("an https receiver has no key")
            if not allow:
                raise BadPayload("an https receiver needs at least one address in allow")
            if hashed is None:
                raise BadPayload("an https receiver needs its secret_hash")
        else:
            if allow or hashed is not None:
                raise BadPayload("allow and a secret belong to an https receiver only")
            if not isinstance(public_key, str) or not public_key.strip():
                raise BadPayload("public_key is required for rsync and sftp")
            if len(public_key) > cert_receiver_helper.MAX_PUBLIC_KEY:
                raise BadPayload("public_key is longer than a public key")
        return Prepared(
            argv=RECEIVER_CLIENT,
            request=cert_receiver_helper.build_request(
                str(request_id),
                receiver=receiver,
                action="add",
                transport=str(transport),
                public_key=public_key if isinstance(public_key, str) else None,
                allow=allow,
                secret_hash=hashed,
            ),
        )

    if operation == "cert_target":
        #
        # A list of registered IDs and one delta - `add` or `remove` of
        # clusters and receivers - checked here for shape only. Whether the
        # targets exist is the helper's to read from the registry. A remove
        # from a cluster is refused while a draft in that cluster names the
        # certificate, the way a deletion is: the draft lives in this
        # database and the helper cannot see it.
        #
        _only(payload, "certificates", "action", "clusters", "receivers", "formats", "deploy")
        certificates = payload.get("certificates")
        if (
            not isinstance(certificates, list)
            or not certificates
            or not all(
                isinstance(item, str) and CERTIFICATE_ID.fullmatch(item) for item in certificates
            )
        ):
            raise BadPayload("certificates must be a non-empty list of certificate IDs")
        if len(certificates) > MAX_DELETE_BATCH:
            raise BadPayload(f"at most {MAX_DELETE_BATCH} certificates in one job")
        if len(set(certificates)) != len(certificates):
            raise BadPayload("certificates contains a duplicate")
        action = payload.get("action")
        if action not in {"add", "remove"}:
            raise BadPayload("action must be add or remove")
        clusters, receivers = _targets(payload)
        formats = _formats(payload, receivers)
        if action == "remove" and formats:
            raise BadPayload("a removal does not take formats")
        if action == "remove" and clusters and draft_references is not None:
            referenced = {
                certificate: tuple(row for row in rows if row.split("/", 1)[0] in clusters)
                for certificate, rows in draft_references(tuple(certificates)).items()
            }
            named = "; ".join(
                f"{certificate} by {', '.join(rows)}"
                for certificate, rows in sorted(referenced.items())
                if rows
            )
            if named:
                raise BadPayload(f"a draft still names a certificate: {named}")
        return Prepared(
            argv=(cert_target_helper.SUDO, *SUDO_FLAGS, cert_target_helper.HELPER),
            request=cert_target_helper.build_request(
                str(request_id),
                certificates=tuple(certificates),
                action=action,
                clusters=clusters,
                receivers=receivers,
                deploy=_flag(payload, "deploy", default=True),
                formats=formats,
            ),
        )

    raise UnknownOperation(operation)


def _requested_by(payload: Mapping[str, Any]) -> str | None:
    """The person a version is recorded for (B207), checked as the helper will.

    Optional: a job queued before the field existed names nobody, and the
    helper then records the worker's own account. Refused here rather than by
    the helper, whose refusal would come after the cluster's lock was taken.
    """

    named = payload.get("requested_by")
    if named is None:
        return None
    try:
        return trailer_name(named)
    except UnfitName as exc:
        raise BadPayload(f"requested_by {exc}") from exc


def _objects(payload: Mapping[str, Any]) -> Mapping[str, Any]:
    """`objects` and the object bookkeeping beside it, checked: one object's or a package's."""

    #
    # A mapping of name to document, where `None` asks for a removal. Every
    # key and every value is checked here rather than trusted to the helper:
    # this payload was built from a form, and the helper's own refusal would
    # arrive as a failed job instead of as a page saying what was wrong.
    #
    objects = payload.get("objects")
    if not isinstance(objects, Mapping) or not objects:
        raise BadPayload("objects must be a non-empty mapping")
    for name, document in objects.items():
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise BadPayload(f"{name!r} is not a usable object name")
        if document is not None and (not isinstance(document, str) or not document):
            raise BadPayload(f"the document for {name} must be a non-empty string or null")
    #
    # `removed_backends` is bookkeeping like `draft` (B250): the backends a
    # removed object had, so the listing can tell the nodes still serve it.
    # Checked because everything in a payload is, and not passed on.
    #
    removed = payload.get("removed_backends")
    if removed is not None:
        if not isinstance(removed, Mapping) or not removed:
            raise BadPayload("removed_backends must be a non-empty mapping")
        for name, backends in removed.items():
            if not isinstance(name, str) or name not in objects or objects[name] is not None:
                raise BadPayload(f"removed_backends names {name!r}, which is not removed")
            if (
                not isinstance(backends, list)
                or not backends
                or not all(
                    isinstance(item, str) and 0 < len(item) <= MAX_BACKEND_NAME for item in backends
                )
            ):
                raise BadPayload(f"the removed backends of {name} must be a list of names")
    #
    # `backend_renames` is bookkeeping too (B253): what this publish renames
    # and brings into use, which the worker writes to `metric_backend_alias`
    # once the publish is done - and only then, so a publish that never
    # happened renames nothing. Checked, and not passed on.
    #
    renames = payload.get("backend_renames")
    if renames is not None:
        if not isinstance(renames, Mapping) or set(renames) != {"renamed", "introduced"}:
            raise BadPayload("backend_renames must say what is renamed and what is introduced")
        renamed, introduced = renames["renamed"], renames["introduced"]
        if not isinstance(renamed, Mapping) or not all(
            _backend_name(old) and _backend_name(new) and old != new for old, new in renamed.items()
        ):
            raise BadPayload("backend_renames.renamed must map names to other names")
        if not isinstance(introduced, list) or not all(map(_backend_name, introduced)):
            raise BadPayload("backend_renames.introduced must be a list of names")
        if not renamed and not introduced:
            raise BadPayload("backend_renames must not be empty")
    return objects


def _sealed_join_key(value: Any, block: str) -> dict[str, str] | None:
    """A v2 block's one-time key as the web sealed it, never in the clear (B317).

    The block is read only for whether it carries a key: what the block means
    is the helper's. A key in the block itself is refused here - the queue is
    a table the web and the worker read, and a key there would outlive the job.
    """

    compact = "".join(block.split()) if isinstance(block, str) else ""
    if compact.startswith(node_enrollment.V2_PREFIXES):
        try:
            if node_enrollment.parse(compact).join_key is not None:
                raise BadPayload("a node's one-time key is queued sealed, never in its block")
        except node_enrollment.EnrollmentError:
            pass
    if value is None:
        return None
    if (
        not isinstance(value, dict)
        or set(value) != {"key_id", "ciphertext"}
        or not all(isinstance(value[name], str) and value[name] for name in value)
    ):
        raise BadPayload("a sealed one-time key is its key ID and its ciphertext")
    return {"key_id": value["key_id"], "ciphertext": value["ciphertext"]}


def prepare(
    *,
    operation: str,
    cluster: str | None,
    request_id: UUID,
    payload: Mapping[str, Any],
    profile_lookup: ProfileLookup | None = None,
    draft_references: DraftReferences | None = None,
    blocklist_lookup: BlocklistLookup | None = None,
    path_list_lookup: PathListLookup | None = None,
) -> Prepared:
    """Build the command for one job, or refuse it.

    `json_mode` is always true here. The command line renders progress for a
    person; the worker has to store a result, and a machine-readable envelope is
    the only form it can honestly parse into one.

    `cluster` is optional because the certificate operations have none: a
    certificate is scoped by the registry, where one may name two clusters and
    another only receivers and none. The queue says the same thing in
    migration 0024, and the three helpers below take a null cluster in their
    requests. Every other operation still requires one, and is given one by the
    check at the end of this function rather than by trusting its caller.
    """

    if operation in CERTIFICATE_OPERATIONS:
        #
        # Refused rather than ignored. A certificate job that arrived carrying a
        # cluster was built by something that disagrees with the queue about what
        # this operation is, and running it would mean acting on the half of that
        # disagreement this process happens to hold.
        #
        if cluster is not None:
            raise BadPayload(f"{operation} names no cluster; this job carries {cluster!r}")
        return _certificate_operation(
            operation=operation,
            request_id=request_id,
            payload=payload,
            profile_lookup=profile_lookup,
            draft_references=draft_references,
            blocklist_lookup=blocklist_lookup,
            path_list_lookup=path_list_lookup,
        )

    #
    # Everything below acts on one cluster, and from here it has one: the
    # database's own constraint says so, and this says it again for a caller
    # that reached `prepare` without going through the queue.
    #
    if cluster is None:
        raise BadPayload(f"{operation} acts on a cluster and this job names none")

    if operation == "backup_run":
        _only(payload)
        return Prepared(
            argv=BACKUP_CLIENT,
            request=backup_job_helper.build_run_request(cluster, str(request_id)),
        )

    if operation == "backup_schedule":
        _only(payload, *backup_job_helper.SCHEDULE_KEYS)
        try:
            requested = backup_schedule_write.schedule(payload)
        except backup_schedule_write.ScheduleWriteError as exc:
            raise BadPayload(str(exc)) from exc
        enabled = _flag(payload, "enabled", default=False)
        return Prepared(
            argv=BACKUP_CLIENT,
            request=backup_job_helper.build_schedule_request(
                cluster, str(request_id), schedule=requested, enabled=enabled
            ),
        )

    #
    # Four branches rather than one test for membership: the test that holds
    # this module, the queue's constraint and the worker's outcomes together
    # reads the operations off these lines.
    #
    if operation == "node_restore_prepare":
        return _restore(operation, cluster, request_id, payload)
    if operation == "node_restore_preview":
        return _restore(operation, cluster, request_id, payload)
    if operation == "node_restore":
        return _restore(operation, cluster, request_id, payload)
    if operation == "node_restore_discard":
        return _restore(operation, cluster, request_id, payload)
    if operation == "node_restore_status":
        return _restore(operation, cluster, request_id, payload)

    if operation == "deploy":
        _only(payload, "allow_vip_unknown", "expected_version")
        expected_version = payload.get("expected_version")
        if expected_version is not None and (
            not isinstance(expected_version, int)
            or isinstance(expected_version, bool)
            or expected_version < 1
        ):
            raise BadPayload("expected_version must be a positive whole number")
        return Prepared(
            argv=(deploy.SUDO, *SUDO_FLAGS, deploy.HELPER),
            request=deploy.build_request(
                cluster,
                str(request_id),
                allow_vip_unknown=_flag(payload, "allow_vip_unknown", default=False),
                json_mode=True,
                #
                # The version the page showed when the button was pressed. The
                # helper deploys that one or refuses; a retry after a lost
                # answer carries the same payload, so it is bound the same way.
                #
                expected_version=expected_version,
                #
                # The worker holds a lease it can lose, and it cannot signal a
                # helper running as root. Holding stdin open is how it keeps a
                # way to say "I have let go" - and the kernel says it for the
                # worker if the worker dies first.
                #
                lifeline=True,
            ),
            lifeline=True,
        )

    if operation == "cert_deploy":
        _only(payload, "allow_vip_unknown")
        return Prepared(
            argv=(cert_deploy.SUDO, *SUDO_FLAGS, cert_deploy.HELPER),
            request=cert_deploy.build_request(
                cluster,
                str(request_id),
                allow_vip_unknown=_flag(payload, "allow_vip_unknown", default=False),
                json_mode=True,
                #
                # The worker holds a lease it can lose, and it cannot signal a
                # helper running as root. Holding stdin open is how it keeps a
                # way to say "I have let go" - and the kernel says it for the
                # worker if the worker dies first.
                #
                lifeline=True,
            ),
            lifeline=True,
        )

    if operation == "revert":
        #
        # No lifeline, and deliberately not by omission.
        #
        # A revert reaches no node. It validates the candidate in the sandbox,
        # commits and publishes - all local, and over in seconds against a
        # sixty-second lease - so there is no window worth building a checkpoint
        # protocol for. The case a lifeline would guard against is closed twice
        # over anyway: `expected_commit` makes a second worker's revert refuse
        # once the commit has moved, and the engine holds the cluster's lock for
        # the length of the operation.
        #
        # What would change this answer: a revert that grows a step touching a
        # node. It should get a lifeline the same day, because everything above
        # stops being true at that point. Reviewed and decided 2026-08-31 as F4.
        #
        _only(payload, "version", "expected_commit", "expected_head", "requested_by")
        version = payload.get("version")
        commit = payload.get("expected_commit")
        head = payload.get("expected_head")
        #
        # A bool is an int in Python, and `version: true` would otherwise revert
        # to version 1. Checked here rather than trusted to the helper, because
        # the helper's refusal would arrive after the cluster's lock was taken.
        #
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise BadPayload("version must be a positive integer")
        if not isinstance(commit, str) or not commit:
            raise BadPayload("expected_commit must be a commit id")
        if head is not None and (not isinstance(head, str) or not head):
            raise BadPayload("expected_head must be a commit id")
        return Prepared(
            argv=(revert.SUDO, *SUDO_FLAGS, revert.HELPER),
            request=revert.build_request(
                cluster,
                str(request_id),
                version=version,
                expected_commit=commit,
                expected_head=head,
                requested_by=_requested_by(payload),
            ),
        )

    if operation == "cluster_node":
        #
        # One node of one cluster, added from its enrollment block, removed
        # by name (B211), or moved to another host name (B295). Shape only
        # here; the block's meaning - the keys, the six files, the proof that
        # the node answers as itself - is the helper's, as when the operator types `haprion-node`. Not through
        # sudo, for the receiver's reason: the helper writes root's
        # known_hosts and the pull accounts' keys, outside this unit's sandbox.
        #
        _only(
            payload,
            "action",
            "block",
            "host",
            "node",
            "join_key",
            "deploy",
            "known_node",
            "requested_by",
        )
        action = payload.get("action")
        requested_by = _requested_by(payload)
        given = set(payload) - {"deploy", "requested_by"}
        #
        # Only the page's note that the block is for a node the cluster has, so the job is
        # named for it before the helper answers (B598); the helper is never told.
        #
        if "known_node" in payload and (payload["known_node"] is not True or action != "add"):
            raise BadPayload("known_node is true, and only for an addition")
        #
        # Whether the change is deployed in the same job when it is the only
        # thing a deploy would roll out (B321). The worker's to act on; the
        # helper is never told.
        #
        if not isinstance(payload.get("deploy", False), bool):
            raise BadPayload("deploy must be true or false")
        if "deploy" in payload and action not in ("add", "remove"):
            raise BadPayload("only an addition or a removal is deployed with it")
        if action == "remove":
            node = payload.get("node")
            if given != {"action", "node"} or not isinstance(node, str) or not node:
                raise BadPayload("a removal names one node and nothing else")
            return Prepared(
                argv=NODE_CLIENT,
                request=node_helper.build_request(
                    cluster, str(request_id), action="remove", node=node, requested_by=requested_by
                ),
            )
        if action == "host":
            #
            # The same node at another name (B295): the node and the new
            # host, nothing else. Whether the machine there holds the pinned
            # key and answers as the node is the helper's to prove.
            #
            node, host = payload.get("node"), payload.get("host")
            if given != {"action", "node", "host"} or not all(
                isinstance(value, str) and value for value in (node, host)
            ):
                raise BadPayload("a host change names one node and its new host")
            return Prepared(
                argv=NODE_CLIENT,
                request=node_helper.build_request(
                    cluster,
                    str(request_id),
                    action="host",
                    node=str(node),
                    host=str(host),
                    requested_by=requested_by,
                ),
            )
        if action != "add":
            raise BadPayload("action must be add, remove or host")
        block, host = payload.get("block"), payload.get("host")
        if "node" in payload:
            raise BadPayload("an addition names its node in the block")
        if not isinstance(block, str) or not block.strip():
            raise BadPayload("an addition needs the node's enrollment block")
        if not isinstance(host, str) or not host:
            raise BadPayload("an addition needs the host name to reach the node at")
        join_key = _sealed_join_key(payload.get("join_key"), block)
        return Prepared(
            argv=NODE_CLIENT,
            request=node_helper.build_request(
                cluster,
                str(request_id),
                action="add",
                block=block,
                host=host,
                join_key=join_key,
                requested_by=requested_by,
            ),
        )

    if operation == "cluster_define":
        #
        # A whole cluster created with its first node or two, or removed (B211,
        # B302).
        # The same socket and the same division as `cluster_node`: the shape is
        # checked here, and what the fields mean - a free name and node path, a
        # certificate the registry has, two blocks made for this cluster - is
        # the helper's, as when the operator types `haprion-cluster`.
        #
        _only(payload, "action", "requested_by", *DEFINITION_FIELDS)
        action = payload.get("action")
        requested_by = _requested_by(payload)
        if action == "remove":
            if set(payload) - {"requested_by"} != {"action"}:
                raise BadPayload("a removal names its cluster and nothing else")
            return Prepared(
                argv=NODE_CLIENT,
                request=node_helper.build_define_request(
                    cluster, str(request_id), action="remove", requested_by=requested_by
                ),
            )
        if action != "add":
            raise BadPayload("action must be add or remove")
        texts = {}
        for field in ("display_name", "vip", "node_path"):
            value = payload.get(field)
            if not isinstance(value, str) or not value:
                raise BadPayload(f"a cluster needs its {field.replace('_', ' ')}")
            texts[field] = value
        certificate = payload.get("default_certificate")
        if certificate is not None and (not isinstance(certificate, str) or not certificate):
            raise BadPayload("the default certificate must be a name")
        pairs: dict[str, list[str]] = {}
        for name in ("blocks", "hosts"):
            value = payload.get(name)
            if (
                not isinstance(value, list)
                or not 1 <= len(value) <= 2
                or not all(isinstance(item, str) and item.strip() for item in value)
            ):
                raise BadPayload(f"a cluster is created with one or two nodes: one or two {name}")
            pairs[name] = [str(item) for item in value]
        if len(pairs["blocks"]) != len(pairs["hosts"]):
            raise BadPayload("a cluster's blocks and hosts must pair up")
        raw_keys = payload.get("join_keys")
        if raw_keys is not None and (
            not isinstance(raw_keys, list) or len(raw_keys) != len(pairs["blocks"])
        ):
            raise BadPayload("a cluster's one-time keys must pair up with its blocks")
        join_keys = (
            [
                _sealed_join_key(value, block)
                for value, block in zip(raw_keys, pairs["blocks"], strict=True)
            ]
            if raw_keys is not None
            else None
        )
        if join_keys is None:
            for block in pairs["blocks"]:
                _sealed_join_key(None, block)
        prefix = payload.get("address_prefix")
        if prefix is not None and (isinstance(prefix, bool) or not isinstance(prefix, int)):
            raise BadPayload("the address prefix must be a number")
        interface = payload.get("address_interface")
        if interface is not None and (not isinstance(interface, str) or not interface):
            raise BadPayload("the interface must be a name")
        return Prepared(
            argv=NODE_CLIENT,
            request=node_helper.build_define_request(
                cluster,
                str(request_id),
                action="add",
                blocks=pairs["blocks"],
                hosts=pairs["hosts"],
                address_prefix=prefix,
                address_interface=interface,
                default_certificate=certificate,
                join_keys=join_keys,
                requested_by=requested_by,
                **texts,
            ),
        )

    if operation == "changes_publish":
        _only(
            payload,
            "objects",
            "network",
            "settings",
            "expected_head",
            "comment",
            "allow_certificate_mismatch",
            "requested_by",
            "drafts",
            "changes",
            "removed_backends",
            "backend_renames",
            "deploy",
            "regenerate",
            "handwritten",
        )
        #
        # `handwritten` publishes the files changed by hand in core/ and
        # manual/, while their fingerprint is the one the page showed, and
        # nothing else (B529). The helper holds it to that; the shape is
        # checked here.
        #
        handwritten = payload.get("handwritten")
        if handwritten is not None and (
            not isinstance(handwritten, str) or not HANDWRITTEN_FINGERPRINT.fullmatch(handwritten)
        ):
            raise BadPayload("handwritten must be the reading's fingerprint")
        if handwritten is not None and any(
            key in payload
            for key in ("objects", "network", "settings", "regenerate", "drafts", "changes")
        ):
            raise BadPayload("a publish of handwritten files carries nothing else")
        #
        # `regenerate` publishes the generated layer made again with the
        # installed product, with no part changed: the one publish that carries
        # no object, network or settings (0.99.11).
        #
        regenerate = payload.get("regenerate", False)
        if not isinstance(regenerate, bool):
            raise BadPayload("regenerate must be true or false")
        #
        # `deploy` asks the worker to deploy the version once it is recorded,
        # in the same job (B257). Read by the worker, never passed on.
        #
        if not isinstance(payload.get("deploy", False), bool):
            raise BadPayload("deploy must be true or false")
        #
        # `drafts` and `changes` are the interface's bookkeeping (B257): which
        # saved rows this publish carries, so each can be recognised as
        # published afterwards. Checked, and never passed on.
        #
        for key in ("drafts", "changes"):
            listed = payload.get(key)
            if listed is None:
                continue
            if not isinstance(listed, list) or not listed:
                raise BadPayload(f"{key} must be a non-empty list")
            for entry in listed:
                if not isinstance(entry, Mapping) or set(entry) != {"id", "revision"}:
                    raise BadPayload(f"each of {key} must name an id and a revision")
                if not isinstance(entry["id"], str) or not entry["id"]:
                    raise BadPayload(f"an id in {key} must be a non-empty string")
                if not isinstance(entry["revision"], int) or isinstance(entry["revision"], bool):
                    raise BadPayload(f"a revision in {key} must be a whole number")
        carried = _objects(payload) if "objects" in payload else None
        network = payload.get("network")
        settings = payload.get("settings")
        for key, document in (("network", network), ("settings", settings)):
            if key in payload and (not isinstance(document, str) or not document):
                raise BadPayload(f"{key} must be a non-empty document")
        if (
            carried is None
            and network is None
            and settings is None
            and not regenerate
            and handwritten is None
        ):
            raise BadPayload("a publish carries objects, a network or settings")
        expected_head = payload.get("expected_head")
        comment = payload.get("comment")
        override = payload.get("allow_certificate_mismatch", False)
        if not isinstance(expected_head, str) or not expected_head:
            raise BadPayload("expected_head must be a commit id")
        if not isinstance(comment, str) or not comment:
            raise BadPayload("comment must be a non-empty string")
        #
        # Only a real boolean reaches the helper. A string "false" arriving as
        # true is how an override turns itself on without anybody deciding to.
        #
        if not isinstance(override, bool):
            raise BadPayload("allow_certificate_mismatch must be true or false")
        return Prepared(
            argv=(changes_publish.SUDO, *SUDO_FLAGS, changes_publish.HELPER),
            request=changes_publish.build_request(
                cluster,
                str(request_id),
                expected_head=expected_head,
                comment=comment,
                objects=carried,
                network=network,
                settings=settings,
                allow_certificate_mismatch=override,
                requested_by=_requested_by(payload),
                regenerate=regenerate,
                handwritten=handwritten,
            ),
        )

    if operation == "server_state":
        #
        # Drain, maintenance or ready (B263). The helper finds every server in
        # the object again before any node is asked; this is the shape only,
        # so a payload that could never be right is refused before sudo.
        #
        _only(payload, "object", "servers", "state")
        object_name, servers, state = (
            payload.get("object"),
            payload.get("servers"),
            payload.get("state"),
        )
        if not isinstance(object_name, str) or not NAME.fullmatch(object_name):
            raise BadPayload("object must be an object name")
        if (
            not isinstance(servers, list)
            or not 0 < len(servers) <= MAX_SERVERS
            or not all(isinstance(entry, str) and entry for entry in servers)
        ):
            raise BadPayload(f"servers must list 1-{MAX_SERVERS} servers")
        if state not in STATES:
            raise BadPayload(f"state must be one of {', '.join(STATES)}")
        return Prepared(
            argv=(server_state_helper.SUDO, *SUDO_FLAGS, server_state_helper.HELPER),
            request=server_state_helper.build_request(
                cluster, str(request_id), object_name=object_name, servers=servers, state=state
            ),
        )

    if operation == UNBLOCK_OPERATION:
        #
        # Lift a dynamic block (B271). The helper reads the addresses as IP
        # addresses and the object in its newest version; this is the shape.
        #
        _only(payload, "object", "addresses")
        object_name, addresses = payload.get("object"), payload.get("addresses")
        if not isinstance(object_name, str) or not NAME.fullmatch(object_name):
            raise BadPayload("object must be an object name")
        if (
            not isinstance(addresses, list)
            or not 0 < len(addresses) <= MAX_ADDRESSES
            or not all(isinstance(entry, str) and entry for entry in addresses)
        ):
            raise BadPayload(f"addresses must list 1-{MAX_ADDRESSES} addresses")
        return Prepared(
            argv=(server_state_helper.SUDO, *SUDO_FLAGS, server_state_helper.HELPER),
            request=server_state_helper.build_unblock_request(
                cluster, str(request_id), object_name=object_name, addresses=addresses
            ),
        )

    raise UnknownOperation(operation)
