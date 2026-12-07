"""Apply a sealed NDES profile through the exact root-only stdin boundary."""

from __future__ import annotations

import base64
import binascii
import fcntl
import os
import sys
from pathlib import Path
from typing import BinaryIO, TextIO

from haprion import exit_codes, file_state, labels, ndes_profiles, ndes_servers
from haprion.cli import cert_job
from haprion.config import DEFAULT_POLICY_PATH, ConfigError, NdesPolicy, load_policy, load_registry
from haprion.dns_profile_keys import KeyFileError, read_private_key
from haprion.dns_profiles import ProfileError, check_profile_id, check_revision
from haprion.envelope import envelope
from haprion.helper_protocol import HelperProtocolError, config_error_code, write_document

OPERATION = ndes_profiles.OPERATION
HELPER = ndes_profiles.HELPER
PARAMETERS = frozenset(
    {"profile", "provider", "profile_schema_version", "key_id", "revision", "ciphertext", "remove"}
)


def _in_use(profile_id: str, references: tuple[str, ...]) -> tuple[str, str, int]:
    """The refusal of a change to a profile that certificates still need as it is."""

    return (
        "profile_in_use",
        f"profile {profile_id!r} is referenced by "
        f"{labels.noun(len(set(references)), 'certificate')}: "
        + ", ".join(sorted(set(references))),
        exit_codes.REFUSED,
    )


def _waiting(references: tuple[str, ...]) -> tuple[str, str, int]:
    """The refusal of a replacement while the CA holds a request it signed.

    Not the removal's "referenced by": a certificate naming a profile never
    stops its replacement, a waiting request does, and the reader is told
    the way on (review 2026-10-29 again, BB06). The interface's row already
    holds the new revision, so it is saved again once the request is gone.
    """

    names = sorted(set(references))
    return (
        "profile_request_waiting",
        f"{'a request for' if len(names) == 1 else 'requests for'} {', '.join(names)} "
        f"{'is' if len(names) == 1 else 'are'} waiting at the CA and "
        f"{'resumes' if len(names) == 1 else 'resume'} only with the profile as it is; "
        f"wait for {'it' if len(names) == 1 else 'them'}, or give "
        f"{'it' if len(names) == 1 else 'them'} up with Abandon request under Certificates, "
        "then save the profile again",
        exit_codes.REFUSED,
    )


def _replaces(
    policy: NdesPolicy, opened: ndes_profiles.OpenedProfile, *, require_secure: bool
) -> bool:
    """Whether applying `opened` changes the profile's record: not a retry of the same one."""

    path = ndes_profiles.record_path(policy, opened.profile_id)
    if not (file_state.exists(path) or file_state.is_symlink(path)):
        return False
    try:
        return (
            ndes_profiles.resolve(policy, opened.profile_id, require_secure=require_secure)
            != opened
        )
    except ProfileError:
        return True


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    input_stream: BinaryIO | None = None,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
) -> int:
    writer = output_stream or sys.stdout
    errors = error_stream or sys.stderr
    try:
        request = cert_job.read_request(
            OPERATION,
            parameters=PARAMETERS,
            input_stream=input_stream,
            argv=sys.argv[1:] if argv is None else argv,
            require_root=require_root,
            helper_name="haprion-ndes-profile-apply-helper",
        )
    except HelperProtocolError as exc:
        errors.write(f"ERROR: {exc}\n")
        return exc.exit_code
    refuse = cert_job.Refuse(OPERATION, request, writer, errors)
    try:
        profile_id = check_profile_id(request.parameters.get("profile"))
        revision = check_revision(request.parameters.get("revision"))
        key_id = request.parameters.get("key_id")
        if not isinstance(key_id, str) or ndes_profiles.KEY_ID.fullmatch(key_id) is None:
            raise ProfileError("key ID is invalid")
        if request.parameters.get("provider") != ndes_profiles.PROVIDER:
            raise ProfileError("provider must be ndes")
        version = request.parameters.get("profile_schema_version")
        if type(version) is not int or version != 1:
            raise ProfileError("profile schema is unsupported")
        encoded = request.parameters.get("ciphertext")
        if not isinstance(encoded, str) or len(encoded) > ndes_profiles.MAX_CIPHERTEXT * 2:
            raise ProfileError("ciphertext must be bounded base64")
        ciphertext = base64.b64decode(encoded, validate=True)
        remove = request.parameters.get("remove", False)
        if not isinstance(remove, bool):
            raise ProfileError("remove must be true or false")
    except (ProfileError, binascii.Error):
        return refuse("bad_input", "NDES profile request has invalid fields", exit_codes.REFUSED)
    try:
        policy = load_policy(policy_path, require_secure=require_secure)
    except ConfigError as exc:
        return refuse(config_error_code(exc.exit_code), str(exc), exc.exit_code)
    if policy.ndes is None:
        return refuse(
            "dependency_unavailable", "runtime policy.ndes is not configured", exit_codes.CONFIG
        )
    try:
        selected = None
        for path in policy.ndes.profiles.private_keys:
            candidate = read_private_key(path, require_secure=require_secure)
            if candidate.key_id == key_id:
                selected = candidate
                break
        if selected is None:
            return refuse(
                "profile_key_unavailable", "NDES profile key is unavailable", exit_codes.CONFIG
            )
    except KeyFileError:
        return refuse(
            "dependency_unavailable", "NDES profile key cannot be read", exit_codes.CONFIG
        )
    try:
        opened = ndes_profiles.open_profile(
            selected, ciphertext, profile_id=profile_id, revision=revision
        )
    except ProfileError as exc:
        return refuse("profile_binding_mismatch", str(exc), exit_codes.REFUSED)
    try:
        ndes_profiles.secure_directory(
            policy.ndes.profiles.directory, require_secure=require_secure
        )
        fd = os.open(
            policy.ndes.profiles.directory / ".apply.lock",
            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
        )
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if remove:
                # The box was opened above, so a removal is bound to the same
                # profile and revision as an apply; the row is deleted by the
                # worker only after this record is gone.
                references = ndes_profiles.pending_requests(
                    policy.ndes, opened.profile_id, require_secure=require_secure
                )
                if policy.certificate_registry is not None:
                    registry = load_registry(
                        policy.certificate_registry, require_secure=require_secure
                    )
                    references += tuple(
                        entry.certificate_id
                        for entry in registry.certificates.values()
                        if entry.source.ndes_profile == opened.profile_id
                    )
                if references:
                    return refuse(*_in_use(opened.profile_id, references))
                ndes_profiles.remove_materialized(
                    policy.ndes, opened.profile_id, require_secure=require_secure
                )
            else:
                #
                # A request the CA still holds is bound to the profile as it
                # was - revision, server, challenge - and a replacement would
                # leave it nothing to resume with (review 2026-10-29, B06,
                # decided in B388). A retry of the same revision is no change.
                #
                waiting = (
                    ndes_profiles.pending_requests(
                        policy.ndes, opened.profile_id, require_secure=require_secure
                    )
                    if _replaces(policy.ndes, opened, require_secure=require_secure)
                    else ()
                )
                if waiting:
                    return refuse(*_waiting(waiting))
                # The server is checked against the policy as it is under the
                # NDES lock, which a server's removal holds too (review
                # 2026-10-28, F05): the reading above may already be stale.
                with ndes_servers.locked():
                    current = load_policy(policy_path, require_secure=require_secure).ndes
                    if current is None:
                        raise ProfileError("runtime policy.ndes is not configured")
                    ndes_profiles.materialize(current, opened, require_secure=require_secure)
        finally:
            os.close(fd)
    except BlockingIOError:
        return refuse("busy", "another NDES profile apply is running", exit_codes.BLOCKED)
    except ndes_servers.NdesServerError as exc:
        return refuse("busy", str(exc), exc.exit_code)
    except ndes_profiles.UnconfirmedServer:
        # Removed between the form and this job (review 2026-10-29, B11).
        return refuse(
            "ndes_server_unconfirmed",
            "the profile's NDES server is no longer confirmed; add it again or choose another",
            exit_codes.CONFIG,
        )
    except (ProfileError, OSError, ConfigError):
        return refuse(
            "dependency_unavailable",
            "NDES profile could not be applied; check protected policy and state",
            exit_codes.CONFIG,
        )
    return write_document(
        writer,
        envelope(
            operation=OPERATION,
            outcome="done",
            cluster=None,
            request_id=request.request_id,
            result={
                "profile": opened.profile_id,
                "provider": "ndes",
                "key_id": opened.key_id,
                "revision": opened.revision,
                **({"removed": True} if remove else {}),
            },
        ),
        0,
    )
