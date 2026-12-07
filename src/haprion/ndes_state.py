"""Where an NDES request's state lives, and whether it is still waiting.

Its own module because both the enrollment engine and the certificate
listing need it, and the listing must not import the engine (which imports
the import path, which imports the listing).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import re
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from haprion import atomic_file, file_state
from haprion.config import CERTIFICATE_ID, CLUSTER_ID, RECEIVER_FORMATS, RECEIVER_ID

MAX_RECORD_BYTES = 64 * 1024
TARGETS_FILE = "targets.json"


REQUEST_NAME = re.compile(r"[0-9a-f]{24}")


def request_directory(state_root: Path, certificate_id: str) -> Path:
    """Where one certificate's request state lives: hashed, so an ID is never a path."""

    return state_root / hashlib.sha256(certificate_id.encode()).hexdigest()[:24]


def request_entries(state_root: Path) -> list[Path]:
    """The entries under the state root whose name can be a request's.

    The one rule for both readers that walk the state root. The renewal
    records' directory and the enrollment locks live beside the requests,
    and counting `renewals/` as a request held every NDES profile after the
    first renewal (review 2026-10-29 again, BB02). Raises OSError when the
    root cannot be listed; the caller decides what that means.
    """

    return sorted(entry for entry in state_root.iterdir() if REQUEST_NAME.fullmatch(entry.name))


def waits_at_ca(directory: Path) -> bool:
    """Whether a request directory is one the CA still holds: its record, and no certificate.

    The one rule for every reader that asks - the listing, the profile's
    removal and replacement, the pass. A directory with the certificate
    beside its record is a request the CA has answered (an import that
    failed after the issue leaves one), and one without a record is no
    request at all; the profile counted both as waiting while the listing
    showed neither, and its refusal pointed at a button the row did not
    have (review 2026-10-29, round 2, BBB03). A record that is there but
    cannot be read is still a record: what it binds is each reader's to
    say. Raises OSError when the directory cannot be looked at.
    """

    if file_state.is_symlink(directory) or not file_state.is_dir(directory):
        return False
    return file_state.lexists(directory / "request.json") and not file_state.lexists(
        directory / "cert.pem"
    )


def request_is_pending(state_root: Path, certificate_id: str) -> bool:
    """Whether a request for this ID is still waiting on the CA (`waits_at_ca`).

    Read as root by the listing helper; a directory that cannot be looked at
    is not pending, because "pending" is a claim.
    """

    try:
        return waits_at_ca(request_directory(state_root, certificate_id))
    except OSError:
        return False


def request_record(state_root: Path, certificate_id: str) -> dict[str, Any] | None:
    """The request's own record, for a resume that names only the certificate.

    The record binds the profile, the names, the endpoint and the trust the
    request was made with; the enrollment engine refuses a resume that
    disagrees with it. Reading it here lets a resume be asked for with
    nothing but the ID - the rest is what the request already is.
    """

    directory = request_directory(state_root, certificate_id)
    record = directory / "request.json"
    try:
        if (
            file_state.is_symlink(directory)
            or file_state.is_symlink(record)
            or not file_state.is_file(record)
        ):
            return None
        if record.stat().st_size > MAX_RECORD_BYTES:
            return None
        loaded = json.loads(record.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def write_targets(
    state_root: Path,
    certificate_id: str,
    *,
    clusters: tuple[str, ...],
    receivers: tuple[str, ...],
    formats: Mapping[str, str] | None = None,
    interface: bool = False,
    exportable: bool = False,
) -> None:
    """Where the certificate goes once the CA answers, kept beside the request.

    Until 2026-09-17 a request the CA was holding was registered at once,
    without material and with these targets, so the listing could show it.
    But the registry's readers assume every entry has a file: the cluster's
    certificate list is built from it and the deploy preflight reads each
    file, so one waiting request refused every rollout to the clusters it
    named (review 2026-09-17, finding 1). The targets live here instead, and
    the registry names the certificate only once it exists.
    """

    directory = request_directory(state_root, certificate_id)
    targets = {
        "clusters": list(clusters),
        "receivers": list(receivers),
        "formats": dict(formats or {}),
        **({"interface": True} if interface else {}),
        **({"exportable": True} if exportable else {}),
    }
    atomic_file.write(directory / TARGETS_FILE, json.dumps(targets).encode("utf-8"), mode=0o600)


def request_targets(
    state_root: Path, certificate_id: str
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The targets a request was made with; empty when none were kept."""

    directory = request_directory(state_root, certificate_id)
    loaded = _bounded_json(directory / TARGETS_FILE, MAX_RECORD_BYTES)
    if not isinstance(loaded, dict):
        return (), ()
    return _ids(loaded.get("clusters"), CLUSTER_ID), _ids(loaded.get("receivers"), RECEIVER_ID)


def request_is_interface(state_root: Path, certificate_id: str) -> bool:
    """Whether the waiting request is for the manager's own interface (B188)."""

    directory = request_directory(state_root, certificate_id)
    loaded = _bounded_json(directory / TARGETS_FILE, MAX_RECORD_BYTES)
    return isinstance(loaded, dict) and loaded.get("interface") is True


def request_is_exportable(state_root: Path, certificate_id: str) -> bool:
    """Whether the waiting request is for an exportable certificate (B255)."""

    directory = request_directory(state_root, certificate_id)
    loaded = _bounded_json(directory / TARGETS_FILE, MAX_RECORD_BYTES)
    return isinstance(loaded, dict) and loaded.get("exportable") is True


def request_formats(state_root: Path, certificate_id: str) -> dict[str, str]:
    """The receiver formats a request was made with (B159); a file older than
    the key, or a format not in the list, reads as `pem` by saying nothing."""

    directory = request_directory(state_root, certificate_id)
    loaded = _bounded_json(directory / TARGETS_FILE, MAX_RECORD_BYTES)
    if not isinstance(loaded, dict):
        return {}
    raw = loaded.get("formats")
    if not isinstance(raw, dict):
        return {}
    return {
        str(receiver_id): str(form)
        for receiver_id, form in raw.items()
        if isinstance(receiver_id, str)
        and RECEIVER_ID.fullmatch(receiver_id)
        and form in RECEIVER_FORMATS
    }


def _ids(value: Any, pattern: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(
        dict.fromkeys(item for item in value if isinstance(item, str) and pattern.fullmatch(item))
    )


def _bounded_json(path: Path, maximum: int) -> Any:
    try:
        if (
            file_state.is_symlink(path)
            or not file_state.is_file(path)
            or path.stat().st_size > maximum
        ):
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None


@dataclass(frozen=True, slots=True)
class PendingRequest:
    """One request the CA is still holding, as the listing shows it."""

    certificate_id: str
    profile_id: str
    domains: tuple[str, ...]
    clusters: tuple[str, ...]
    receivers: tuple[str, ...]


def pending_requests(state_root: Path) -> tuple[PendingRequest, ...]:
    """Every request still waiting on the CA, read as root by the listing helper.

    The registry does not name these (see `write_targets`), so the listing
    has to ask here to show them at all. A directory whose record cannot be
    read, or whose certificate ID is not one, is not a request - "pending" is
    a claim, and an unreadable directory cannot make it.
    """

    found: list[PendingRequest] = []
    try:
        entries = request_entries(state_root)
    except OSError:
        return ()
    for entry in entries:
        try:
            if not waits_at_ca(entry):
                continue
        except OSError:
            continue
        record = _bounded_json(entry / "request.json", MAX_RECORD_BYTES)
        if not isinstance(record, dict):
            continue
        certificate_id = record.get("certificate")
        profile_id = record.get("profile")
        domains = record.get("domains")
        if (
            not isinstance(certificate_id, str)
            or not CERTIFICATE_ID.fullmatch(certificate_id)
            or request_directory(state_root, certificate_id) != entry
            or not isinstance(profile_id, str)
            or not isinstance(domains, list)
        ):
            continue
        clusters, receivers = request_targets(state_root, certificate_id)
        found.append(
            PendingRequest(
                certificate_id,
                profile_id,
                tuple(name for name in domains if isinstance(name, str)),
                clusters,
                receivers,
            )
        )
    return tuple(found)


def remove_request(state_root: Path, certificate_id: str) -> bool:
    """Remove one request's directory, key and all. True when there was one.

    A request the CA rejected, one that never reached Certmonger, or one
    whose certificate is being deleted has nothing left to resume; leaving
    the directory made the ID unusable and the profile unremovable (review
    2026-09-17, finding 2).
    """

    directory = request_directory(state_root, certificate_id)
    try:
        info = directory.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise OSError(f"NDES request path is not a directory: {directory}")
    shutil.rmtree(directory)
    return True


#
# The renewal record: what the last scheduled renewal did to one certificate,
# written by `ndes_renew` as root and read by the listing helper as root.
#
RECORDS_DIRECTORY = "renewals"
MAX_RENEWAL_RECORD_BYTES = 16 * 1024


def records_directory(state_root: Path) -> Path:
    return state_root / RECORDS_DIRECTORY


def record_path(state_root: Path, certificate_id: str) -> Path:
    """Hashed like the request directory, so an ID is never a path."""

    return records_directory(state_root) / (
        request_directory(state_root, certificate_id).name + ".json"
    )


def _read_renewal(state_root: Path, certificate_id: str) -> dict[str, Any] | None:
    path = record_path(state_root, certificate_id)
    try:
        if (
            file_state.is_symlink(path)
            or not file_state.is_file(path)
            or path.stat().st_size > MAX_RENEWAL_RECORD_BYTES
        ):
            return None
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(loaded, dict):
        return None
    attempted = loaded.get("attempted_at")
    outcome = loaded.get("outcome")
    message = loaded.get("message")
    if (
        not isinstance(attempted, str)
        or outcome not in {"renewed", "pending", "failed"}
        or not isinstance(message, str)
    ):
        return None
    return loaded


def renewal_record(state_root: Path, certificate_id: str) -> dict[str, Any] | None:
    """The last attempt's record, or None; anything unreadable is no record."""

    loaded = _read_renewal(state_root, certificate_id)
    if loaded is None:
        return None
    return {
        "attempted_at": loaded["attempted_at"],
        "outcome": loaded["outcome"],
        "message": loaded["message"][:1000],
    }


def renewal_of(
    state_root: Path, certificate_id: str, *, fingerprint: str, not_before: datetime
) -> dict[str, Any] | None:
    """The record, when it is about the certificate the source holds now; None otherwise.

    The record is the pass's word about an attempt to renew one certificate.
    A certificate made since - by *Renew…*, *Resume enrollment*, the
    terminal command or anything else - is not the one it spoke of, and a
    failure read off it stood on the row for months (review 2026-10-29,
    round 2, BBB01). It names the certificate's SHA-256; one written before
    it did is the current certificate's when it is no older than it.
    """

    loaded = _read_renewal(state_root, certificate_id)
    if loaded is None:
        return None
    named = loaded.get("fingerprint_sha256")
    if isinstance(named, str):
        if named != fingerprint:
            return None
    else:
        try:
            attempted = datetime.fromisoformat(loaded["attempted_at"])
        except ValueError:
            return None
        if attempted.tzinfo is None or attempted < not_before:
            return None
    return renewal_record(state_root, certificate_id)


def end_renewal(state_root: Path, certificate_id: str) -> None:
    """Drop the record once an enrollment has given the row a newer word than it.

    Called under the enrollment's lock when a certificate has been imported
    or the CA holds a request: the material, or the request on the disk,
    is then what the row says, whoever asked (review 2026-10-29, round 2,
    BBB01). Best effort: the record names the certificate it was about, so
    one left behind is not read for another.
    """

    with contextlib.suppress(OSError):
        record_path(state_root, certificate_id).unlink(missing_ok=True)


def forget_renewal(state_root: Path, certificate_id: str) -> None:
    """Drop a renewal record that speaks of a request, once the request is given up.

    A `pending` or `failed` record is the last pass's word about the request
    an abandon has just removed; left, the row went back to *Renewal pending*
    or kept pointing at *Abandon request* (review 2026-10-29 again, BB03). A
    `renewed` record is about a certificate that exists, and stays. Best
    effort, as `end_renewal`: the request is already gone, and an abandon
    that took effect is not reported as one that could not run.
    """

    record = renewal_record(state_root, certificate_id)
    if record is not None and record["outcome"] in {"pending", "failed"}:
        end_renewal(state_root, certificate_id)
