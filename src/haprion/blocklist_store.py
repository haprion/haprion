"""Where a blocklist lives on the manager, and the sealed secret that gets it there (B500).

Settings keeps each list in the database; the list's password or token is
sealed by the web against the installation's DNS profile key (B146), which the
web cannot open again. The worker's job hands both to a root helper, which
opens the secret, checks that the box was sealed for this list and this
revision, and writes the definition here, root-only. The refresh timer reads it
from here and nowhere else, so the CLI fetches a list without the web.

    /etc/haprion/blocklists/<name>.json    the definition and the secret, 0600 in a 0700 directory
    /var/lib/haprion/blocklists/<name>.lst the last good list, before its exceptions
    /var/lib/haprion/blocklists/state.json when each list was fetched or failed, and why

The sealed plaintext carries its own binding, as a DNS profile's does: a box
sealed for one list, for another source (the URL, the kind of authorization and
the username) or at an older revision than the row's `secret_revision` opens
and is refused. The source is in the box because a password belongs to the
account at the address it was typed for: a web that could keep it while the
URL changed could make root send it to any host.

The row's `revision` rises with every save; its `secret_revision` only when a
password or token is sealed. The definition carries both, so the refresh timer
can tell a changed source from a changed exception.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from haprion import atomic_file, blocklists, file_state
from haprion.dns_profile_keys import (
    DnsProfilePrivateKey,
    DnsProfilePublicKey,
    KeyFileError,
    open_sealed,
    seal,
)

OPERATION = "blocklist_apply"
HELPER = "/opt/haprion/current/bin/haprion-blocklist-apply-helper"
SCHEMA_VERSION = 1
DEFINITIONS = Path("/etc/haprion/blocklists")
STATE = Path("/var/lib/haprion/blocklists")
MAX_REVISION = 1_000_000
MAX_CIPHERTEXT = 16384
SUFFIX = ".json"
LIST_SUFFIX = ".lst"
STATE_FILE = "state.json"


class StoreError(ValueError):
    """A definition, a box or a state file that is not what it must be."""


@dataclass(frozen=True)
class Stored:
    """A definition as root keeps it."""

    definition: blocklists.Definition
    secret: str
    revision: int
    secret_revision: int = 1

    @property
    def source(self) -> str:
        return source_key(self.definition, self.secret_revision)


@dataclass(frozen=True)
class ListState:
    """What the last attempt at a list did; times are ISO 8601 in UTC."""

    fetched_at: str | None = None
    attempted_at: str | None = None
    failed_at: str | None = None
    error: str = ""
    entries: int = 0
    skipped: int = 0
    source: str = ""
    """`source_key` of what the last attempt fetched from."""
    kept_source: str = ""
    """`source_key` of what the kept list was fetched from; another than `source` after a source change that failed."""
    held_at: str | None = None
    """When a version that grew past `grew_too_far` was fetched and held; None while none is (A3)."""
    held_entries: int = 0
    held_reach: str = ""
    """What grew, in words: "IPv4 addresses grew from 15 000 000 to 120 000 000"."""


def source_key(definition: blocklists.Definition, secret_revision: int) -> str:
    """What a fetch depends on, as a digest: the URL, the authorization, the username and the secret's revision.

    The digest, not the parts, goes in the state file, which anyone on the
    manager may read and a URL may carry a token in its query. An exception,
    the interval and the description are not in it: changing them is not a
    new source.
    """

    text = json.dumps(
        [definition.url, definition.authorization, definition.username, secret_revision],
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_revision(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_REVISION:
        raise StoreError("the revision is not a number from 1 to 1 000 000")
    return value


# - the sealed secret -------------------------------------------------------


def seal_secret(
    public_key: DnsProfilePublicKey,
    *,
    definition: blocklists.Definition,
    revision: int,
    secret: str,
) -> bytes:
    """The secret sealed for root, bound to this list, its source and this revision."""

    check_revision(revision)
    if len(secret) > blocklists.SECRET_MAX or any(c in secret for c in "\r\n"):
        raise StoreError("the password or token is too long or holds a line break")
    plaintext = {
        "schema_version": SCHEMA_VERSION,
        "blocklist": definition.name,
        "key_id": public_key.key_id,
        "revision": revision,
        "url": definition.url,
        "authorization": definition.authorization,
        "username": definition.username,
        "secret": secret,
    }
    return seal(public_key, json.dumps(plaintext, separators=(",", ":")).encode("utf-8"))


def open_secret(
    key: DnsProfilePrivateKey,
    ciphertext: bytes,
    *,
    definition: blocklists.Definition,
    revision: int,
) -> str:
    """The secret, if the box was sealed for this list and source at `revision` or later.

    `StoreError` names the binding that failed. `revision` is the row's
    `secret_revision`: the definition's own revision may be newer, since a
    save that leaves the password alone does not seal it again.
    """

    check_revision(revision)
    if len(ciphertext) > MAX_CIPHERTEXT:
        raise StoreError("the sealed secret is larger than one can be")
    try:
        plaintext = open_sealed(key, ciphertext)
    except KeyFileError as exc:
        raise StoreError(f"the secret was not sealed against key {key.key_id}") from exc
    try:
        document = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise StoreError("the opened secret is not a JSON document") from None
    expected = {
        "schema_version",
        "blocklist",
        "key_id",
        "revision",
        "url",
        "authorization",
        "username",
        "secret",
    }
    if isinstance(document, dict) and set(document) == expected - {
        "url",
        "authorization",
        "username",
    }:
        raise StoreError(
            "the password or token was sealed before it was bound to its source: type it again"
        )
    if not isinstance(document, dict) or set(document) != expected:
        raise StoreError("the opened secret does not have the blocklist shape")
    if document["schema_version"] != SCHEMA_VERSION:
        raise StoreError("the opened secret has a schema version this helper does not read")
    if document["blocklist"] != definition.name:
        raise StoreError("the secret was sealed for another blocklist")
    if document["key_id"] != key.key_id:
        raise StoreError("the opened secret names another key than the one that opened it")
    if (document["url"], document["authorization"], document["username"]) != (
        definition.url,
        definition.authorization,
        definition.username,
    ):
        raise StoreError(
            "the password or token was sealed for another URL, kind of authorization or "
            "username: type it again"
        )
    sealed_revision = document["revision"]
    if type(sealed_revision) is not int or sealed_revision < revision:
        raise StoreError("the secret is an older revision than the job asked for")
    check_revision(sealed_revision)
    secret = document["secret"]
    if not isinstance(secret, str) or len(secret) > blocklists.SECRET_MAX:
        raise StoreError("the opened secret is not text")
    return secret


# - the definitions ---------------------------------------------------------


def _secure_directory(path: Path, *, require_secure: bool) -> None:
    try:
        status = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise StoreError(f"cannot read {path}: {exc.strerror}") from exc
    if not stat.S_ISDIR(status.st_mode):
        raise StoreError(f"{path} is not a directory")
    if require_secure and (status.st_uid != 0 or stat.S_IMODE(status.st_mode) != 0o700):
        raise StoreError(f"{path} must be owned by root, mode 0700")


def _document(stored: Stored) -> dict[str, Any]:
    item = stored.definition
    return {
        "schema_version": SCHEMA_VERSION,
        "revision": stored.revision,
        "secret_revision": stored.secret_revision,
        "name": item.name,
        "description": item.description,
        "url": item.url,
        "authorization": item.authorization,
        "username": item.username,
        "every_hours": item.every_hours,
        "excepts": list(item.excepts),
        "secret": stored.secret,
    }


def write(
    stored: Stored,
    *,
    directory: Path = DEFINITIONS,
    require_secure: bool = True,
    warnings: list[str] | None = None,
) -> Path:
    """Write one definition atomically, root-only, as the database has it.

    A file at a higher revision is replaced, and `warnings` says so: the
    database is what a person saw and saved, and a restored dump or a
    hand-edited file would otherwise leave the list impossible to save until
    its revision had been counted past the file's (review 26-11-24, PW02).
    The job asks with the row's current revision, and the queue runs one such
    job at a time, so a stale job cannot arrive after a newer one.
    """

    _secure_directory(directory, require_secure=require_secure)
    check_revision(stored.revision)
    path = directory / f"{stored.definition.name}{SUFFIX}"
    if warnings is not None and file_state.exists(path):
        try:
            present = _read_one(path)
        except StoreError:
            present = None
        if present is not None and present.revision > stored.revision:
            warnings.append(
                f"{stored.definition.name} was at revision {present.revision}, ahead of "
                f"revision {stored.revision}; it is written as the database has it"
            )
    content = json.dumps(_document(stored), separators=(",", ":"), sort_keys=True) + "\n"
    try:
        atomic_file.write(path, content.encode("utf-8"), mode=0o600)
    except OSError as exc:
        raise StoreError(f"{path} could not be written: {exc.strerror}") from exc
    return path


def content_digest(definition: blocklists.Definition) -> str:
    """What a definition says, as one digest: everything of it but the secret.

    The manager compares the database's row with the file root keeps by this
    and the revision. The secret is root's alone and is not in it (review
    26-11-24, PW02).
    """

    text = json.dumps(
        [
            definition.description,
            definition.url,
            definition.authorization,
            definition.username,
            definition.every_hours,
            list(definition.excepts),
        ],
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def listing(*, directory: Path = DEFINITIONS) -> list[dict[str, Any]]:
    """Each definition file as the poller reads it: name, revision and `content_digest`.

    A file that cannot be read is revision 0 and no digest, which no row equals.
    """

    if not file_state.exists(directory):
        return []
    entries: list[dict[str, Any]] = []
    for path in sorted(
        p for p in directory.iterdir() if p.suffix == SUFFIX and not p.name.startswith(".")
    ):
        name = path.name[: -len(SUFFIX)]
        if not blocklists.NAME.fullmatch(name):
            continue
        try:
            stored = _read_one(path)
        except StoreError:
            entries.append({"name": name, "revision": 0, "digest": ""})
            continue
        entries.append(
            {
                "name": name,
                "revision": stored.revision,
                "digest": content_digest(stored.definition),
            }
        )
    return entries


def remove(name: str, *, directory: Path = DEFINITIONS, require_secure: bool = True) -> bool:
    """Remove a definition; whether there was one."""

    blocklists.checked_name(name)
    _secure_directory(directory, require_secure=require_secure)
    path = directory / f"{name}{SUFFIX}"
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise StoreError(f"{path} could not be removed: {exc.strerror}") from exc
    atomic_file.sync_directory(directory)
    return True


def forget(name: str, *, directory: Path = STATE) -> None:
    """Remove the last good list and the state of a list that is gone, so one made again under the name starts empty.

    A state left behind would say the list was fetched from this source at that
    time, and a list made again with the same name and URL would not be due
    while its file is missing.
    """

    try:
        list_path(name, directory=directory).unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise StoreError(f"the kept list of {name} could not be removed: {exc.strerror}") from exc
    release_held(name, directory=directory)
    (directory / f"{blocklists.checked_name(name)}{ACCEPT_SUFFIX}").unlink(missing_ok=True)
    states = read_state(directory=directory)
    if name in states:
        del states[name]
        write_state(states, directory=directory)


#
# An interval an earlier release offered, as this one reads it (B619): migration
# 0138 gives the row the same, so the file and the row stay in step without an
# apply, and the next one writes it.
#
EARLIER_HOURS = {6: 4}


def _read_one(path: Path) -> Stored:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError(f"{path} could not be read as a blocklist") from exc
    expected = {
        "schema_version",
        "revision",
        "secret_revision",
        "name",
        "description",
        "url",
        "authorization",
        "username",
        "every_hours",
        "excepts",
        "secret",
    }
    if not isinstance(document, dict) or set(document) != expected:
        raise StoreError(f"{path} does not have the blocklist shape")
    if document["schema_version"] != SCHEMA_VERSION:
        raise StoreError(f"{path} has a schema version this release does not read")
    excepts = document["excepts"]
    secret = document["secret"]
    if not isinstance(excepts, list) or not all(isinstance(e, str) for e in excepts):
        raise StoreError(f"{path}: excepts is not a list of text")
    if not isinstance(secret, str):
        raise StoreError(f"{path}: the secret is not text")
    every = document["every_hours"]
    if isinstance(every, int):
        every = EARLIER_HOURS.get(every, every)
    try:
        item = blocklists.definition(
            name=document["name"],
            url=document["url"],
            every_hours=every,
            authorization=document["authorization"],
            username=document["username"],
            description=document["description"],
            excepts=excepts,
        )
    except ValueError as exc:
        raise StoreError(f"{path}: {exc}") from exc
    if path.name != f"{item.name}{SUFFIX}":
        raise StoreError(f"{path} holds the blocklist {item.name}")
    return Stored(
        definition=item,
        secret=secret,
        revision=check_revision(document["revision"]),
        secret_revision=check_revision(document["secret_revision"]),
    )


def read_all(*, directory: Path = DEFINITIONS) -> tuple[Stored, ...]:
    """Every definition, by name; a directory not made yet holds none."""

    if not file_state.exists(directory):
        return ()
    found = sorted(
        p for p in directory.iterdir() if p.suffix == SUFFIX and not p.name.startswith(".")
    )
    return tuple(_read_one(path) for path in found)


# - the last good list and the state ---------------------------------------


def list_path(name: str, *, directory: Path = STATE) -> Path:
    return directory / f"{blocklists.checked_name(name)}{LIST_SUFFIX}"


HELD_SUFFIX = ".held"


def held_path(name: str, *, directory: Path = STATE) -> Path:
    return directory / f"{blocklists.checked_name(name)}{HELD_SUFFIX}"


#
# The first line of a held file, a comment to a list's reader: the time its
# state names it by. A file of an earlier release has none.
#
HELD_LINE = "# held at "


def hold(
    name: str,
    networks: tuple[blocklists.Network, ...],
    held_at: str,
    *,
    directory: Path = STATE,
) -> None:
    """Keep a version too far from the last good one beside it, until it is accepted (A3)."""

    content = f"{HELD_LINE}{held_at}\n".encode("ascii") + blocklists.render(networks)
    atomic_file.write(held_path(name, directory=directory), content, mode=0o600)


def release_held(name: str, *, directory: Path = STATE) -> None:
    """The held version is no longer waiting: a later fetch came back within reach, or it was accepted."""

    held_path(name, directory=directory).unlink(missing_ok=True)


ACCEPT_SUFFIX = ".accept"


def request_accept(name: str, held_at: str, *, directory: Path = STATE) -> None:
    """Ask the next refresh pass to send the version held at `held_at` (*Accept*, A3).

    Asked, not done: a pass may be running, and the state is the pass's to
    write, under its lock. The time names the version that was shown, so one
    held after it is not accepted in its place.
    """

    if len(held_at) > 64 or not held_at.isascii():
        raise StoreError("held_at is not a time this state wrote")
    atomic_file.write(
        directory / f"{blocklists.checked_name(name)}{ACCEPT_SUFFIX}",
        held_at.encode("ascii"),
        mode=0o600,
    )


def accept_requested(names: Iterable[str], *, directory: Path = STATE) -> tuple[str, ...]:
    """Do what was asked of `names`, in a pass under its lock: the lists whose held version is now kept.

    A request for a version that is no longer the one held - accepted, or
    replaced by a later fetch - is dropped.
    """

    accepted = []
    for name in names:
        path = directory / f"{blocklists.checked_name(name)}{ACCEPT_SUFFIX}"
        try:
            asked = path.read_bytes().decode("ascii", "replace")
        except FileNotFoundError:
            continue
        state = read_state(directory=directory).get(name)
        current = state is not None and _same_moment(state.held_at, asked)
        if current and accept_held(name, directory=directory) is not None:
            accepted.append(name)
        path.unlink(missing_ok=True)
    return tuple(accepted)


def _same_moment(held_at: str | None, asked: str) -> bool:
    """Whether the two name one time, however each was written (the web reads it back from PostgreSQL)."""

    if held_at is None:
        return False
    try:
        return datetime.fromisoformat(held_at) == datetime.fromisoformat(asked)
    except ValueError:
        return False


def accept_held(name: str, *, directory: Path = STATE) -> int | None:
    """Make the held version the kept one (*Accept*, A3); its entries, or None when none was held.

    The state says the list was fetched when the held version was, so the
    refresh that follows sends it on and the next fetch compares with it.

    None also when the file is not the version the state names: it is written
    before the state, so a pass that died between the two left one nobody was
    shown (review 2026-12-22, V03).
    """

    path = held_path(name, directory=directory)
    try:
        body = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StoreError(f"the held list of {name} could not be read: {exc.strerror}") from exc
    try:
        networks = blocklists.parse(body).networks
    except blocklists.BlocklistError as exc:
        raise StoreError(f"the held list of {name} is not a list: {exc}") from exc
    states = read_state(directory=directory)
    state = states.get(name, ListState())
    first = body.split(b"\n", 1)[0].decode("ascii", "replace")
    if first.startswith(HELD_LINE) and first.removeprefix(HELD_LINE) != state.held_at:
        return None
    keep(name, networks, directory=directory)
    states[name] = replace(
        state,
        fetched_at=state.held_at or state.fetched_at,
        entries=len(networks),
        kept_source=state.source,
        held_at=None,
        held_entries=0,
        held_reach="",
    )
    write_state(states, directory=directory)
    release_held(name, directory=directory)
    return len(networks)


def keep(name: str, networks: tuple[blocklists.Network, ...], *, directory: Path = STATE) -> None:
    """Keep a good list as fetched, before exceptions, so an exception changes it without a fetch."""

    atomic_file.write(list_path(name, directory=directory), blocklists.render(networks), mode=0o600)


def kept(name: str, *, directory: Path = STATE) -> tuple[blocklists.Network, ...] | None:
    """The last good list, or None when none was kept."""

    try:
        body = list_path(name, directory=directory).read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StoreError(f"the kept list of {name} could not be read: {exc.strerror}") from exc
    try:
        return blocklists.parse(body).networks
    except blocklists.BlocklistError as exc:
        raise StoreError(f"the kept list of {name} is not a list: {exc}") from exc


def read_state(*, directory: Path = STATE) -> dict[str, ListState]:
    try:
        document = json.loads((directory / STATE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError("the blocklist state could not be read") from exc
    if not isinstance(document, dict) or not isinstance(document.get("lists"), dict):
        raise StoreError("the blocklist state does not have its shape")
    states: dict[str, ListState] = {}
    for name, entry in document["lists"].items():
        if not isinstance(entry, dict) or not blocklists.NAME.fullmatch(name):
            raise StoreError("the blocklist state does not have its shape")
        try:
            states[name] = ListState(**entry)
        except TypeError as exc:
            raise StoreError(f"the state of {name} does not have its shape") from exc
    return states


def write_state(states: Mapping[str, ListState], *, directory: Path = STATE) -> None:
    document = {
        "schema_version": SCHEMA_VERSION,
        "lists": {name: asdict(states[name]) for name in sorted(states)},
    }
    content = json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n"
    atomic_file.write(directory / STATE_FILE, content.encode("utf-8"), mode=0o644)


# - the worker's request ----------------------------------------------------


def build_request(
    request_id: str,
    *,
    stored: blocklists.Definition | None,
    name: str,
    revision: int,
    secret_revision: int = 1,
    key_id: str | None = None,
    ciphertext: bytes | None = None,
    accept: str | None = None,
) -> str:
    """The request the worker sends the apply helper; `stored` None removes the definition.

    `accept`, with `stored` None, is *Accept* instead (A3): the time the
    version to send was held at, and no definition is written.

    The box travels base64 inside the JSON, as a DNS profile's does, and the
    helper holds it to the list's name and source and to `secret_revision`, the
    revision the secret was last sealed at, which `revision` may be ahead of.
    """

    parameters: dict[str, Any] = {"name": name, "revision": revision}
    if accept is not None:
        parameters["accept"] = accept
    elif stored is None:
        parameters["remove"] = True
    else:
        parameters.update(
            {
                "secret_revision": secret_revision,
                "url": stored.url,
                "every_hours": stored.every_hours,
                "authorization": stored.authorization,
                "username": stored.username,
                "description": stored.description,
                "excepts": list(stored.excepts),
            }
        )
        if ciphertext is not None:
            parameters["key_id"] = key_id
            parameters["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
    return json.dumps(
        {
            "schema_version": 1,
            "operation": OPERATION,
            "cluster": None,
            "request_id": request_id,
            "parameters": parameters,
        },
        separators=(",", ":"),
    )
