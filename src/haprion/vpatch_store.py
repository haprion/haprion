"""Where the virtual patches live on the manager (B628).

The rules are CrowdSec's, fetched by the manager and sent to the nodes as a file
beside the configuration, the way the blocklists are. What is kept here:

    /etc/haprion/virtual-patching/settings.json    whether they are fetched, and how often
    /var/lib/haprion/virtual-patching/rules.conf   the rules in force, as the engine reads them
    /var/lib/haprion/virtual-patching/rules.json   what each of them is: name, CVEs, rule numbers
    /var/lib/haprion/virtual-patching/*.held       a much smaller version, waiting to be accepted
    /var/lib/haprion/virtual-patching/state.json   when they were fetched or refused, and why
    /var/lib/haprion/virtual-patching/hub/         the source's files, by the SHA-256 it gives them

`state.json` is written last. A pass that dies before it leaves the state of the
version before, and the next pass fetches and writes the same files again.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime
from pathlib import Path

from haprion import atomic_file, blocklists
from haprion.proxy_model import PATCH_NAME

SCHEMA_VERSION = 1
SETTINGS = Path("/etc/haprion/virtual-patching/settings.json")
STATE = Path("/var/lib/haprion/virtual-patching")
STATE_FILE = "state.json"
RULES_FILE = "rules.conf"
INDEX_FILE = "rules.json"
HELD_SUFFIX = ".held"
ACCEPT_FILE = "accept"
FETCH_HOURS = blocklists.FETCH_HOURS
DEFAULT_HOURS = 4
#
# What the converter writes at most, the rules and what they are together
# (`maxOutput` in tools/vpatch-engine/convert/main.go).
#
MAX_BYTES = 4 * 1024 * 1024


class StoreError(ValueError):
    """The settings, the state or the kept rules cannot be used."""


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: bool = False
    every_hours: int = DEFAULT_HOURS


@dataclass(frozen=True, slots=True)
class Patch:
    """One of the source's patches: a name, and the numbers its rules have in this version."""

    name: str
    description: str
    label: str
    cves: tuple[str, ...]
    ids: tuple[int, ...]
    source: str = ""
    """The SHA-256 of the source's file, by which a patch that was changed is told."""
    changed_at: str | None = field(default=None, compare=False)
    """When this manager got it, or got it changed; None for one it has had from the start."""


@dataclass(frozen=True, slots=True)
class Rules:
    """One version of the rules, whole: what the engine reads, and what that is."""

    version: str
    conf: str
    patches: tuple[Patch, ...]


@dataclass(frozen=True)
class State:
    """What the refresh timer last did.

    `failure` says which half an error is about: the source did not answer as
    it should (`source`), or its rules were not taken (`rules`). The rules in
    force stay in either case.
    """

    attempted_at: str | None = None
    fetched_at: str | None = None
    failed_at: str | None = None
    failure: str = ""
    error: str = ""
    #
    # The source's own name for the index last worked through, and what worked
    # through it: with both the same there is nothing new to do.
    #
    etag: str = ""
    prepared_by: str = ""
    #
    # The rules in force.
    #
    version: str = ""
    taken_at: str | None = None
    digest: str = ""
    patches: int = 0
    rules: int = 0
    #
    # A version with less than half the patches, waiting for *Accept*.
    #
    held_at: str | None = None
    held_version: str = ""
    held_patches: int = 0
    held_digest: str = ""


def read_settings(path: Path = SETTINGS) -> Settings:
    """What Settings says; nothing written yet is off."""

    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Settings()
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError(f"{path} could not be read") from exc
    if not isinstance(document, dict) or document.get("schema_version") != SCHEMA_VERSION:
        raise StoreError(f"{path} does not have its shape")
    return checked_settings(document.get("enabled"), document.get("every_hours"))


def checked_settings(enabled: object, every_hours: object) -> Settings:
    if not isinstance(enabled, bool):
        raise StoreError("enabled is true or false")
    if isinstance(every_hours, bool) or every_hours not in FETCH_HOURS:
        raise StoreError(blocklists.FETCH_HOURS_RULE)
    return Settings(enabled=enabled, every_hours=int(str(every_hours)))


def write_settings(settings: Settings, path: Path = SETTINGS) -> None:
    document = {"schema_version": SCHEMA_VERSION, **asdict(settings)}
    content = json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n"
    atomic_file.write(path, content.encode("utf-8"), mode=0o600)


def read_state(directory: Path = STATE) -> State:
    try:
        document = json.loads((directory / STATE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return State()
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError("the virtual patching state could not be read") from exc
    if not isinstance(document, dict) or not isinstance(document.get("state"), dict):
        raise StoreError("the virtual patching state does not have its shape")
    #
    # A field this release does not know is another release's, before a rollback
    # to this one: passed over, and gone with the next pass's writing.
    #
    known = {field.name for field in fields(State)}
    return State(**{name: value for name, value in document["state"].items() if name in known})


def write_state(state: State, directory: Path = STATE) -> None:
    document = {"schema_version": SCHEMA_VERSION, "state": asdict(state)}
    content = json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n"
    atomic_file.write(directory / STATE_FILE, content.encode("utf-8"), mode=0o644)


# - the rules ---------------------------------------------------------------


def patches_of(index: object) -> tuple[Patch, ...]:
    """The converter's index, held to its shape: names an exception can name, numbers once each."""

    entries = index.get("rules") if isinstance(index, Mapping) else None
    if not isinstance(entries, list):
        raise StoreError("the index of the rules does not have its shape")
    patches = []
    seen: set[int] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise StoreError("the index of the rules does not have its shape")
        name, cves, ids = entry.get("name"), entry.get("cves"), entry.get("ids")
        if not isinstance(name, str) or not PATCH_NAME.fullmatch(name):
            raise StoreError("the index of the rules has a name that is not a patch's")
        if (
            not isinstance(cves, list)
            or not all(isinstance(cve, str) for cve in cves)
            or not isinstance(ids, list)
            or not ids
            or not all(type(number) is int and 0 < number < 2**32 for number in ids)
        ):
            raise StoreError(f"the index of the rules does not describe {name}")
        source, changed_at = entry.get("source", ""), entry.get("changed_at")
        if not isinstance(source, str) or not isinstance(changed_at, str | None):
            raise StoreError(f"the index of the rules does not describe {name}")
        if seen & set(ids):
            raise StoreError(f"{name} has a rule number another patch has")
        seen.update(ids)
        patches.append(
            Patch(
                name=name,
                description=str(entry.get("description") or ""),
                label=str(entry.get("label") or ""),
                cves=tuple(cves),
                ids=tuple(ids),
                source=source,
                changed_at=changed_at,
            )
        )
    if len({patch.name for patch in patches}) != len(patches):
        raise StoreError("the index of the rules has a patch twice")
    return tuple(patches)


def _index(rules: Rules) -> bytes:
    document = {
        "schema_version": SCHEMA_VERSION,
        "version": rules.version,
        "sha256": digest(rules.conf),
        "rules": [asdict(patch) for patch in rules.patches],
    }
    return (json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")


def digest(conf: str) -> str:
    return hashlib.sha256(conf.encode("utf-8")).hexdigest()


def _whole(rules: Rules) -> str:
    """What tells one version from another: the index, which names the rules by their sum."""

    return hashlib.sha256(_index(rules)).hexdigest()


def _write(rules: Rules, directory: Path, suffix: str) -> None:
    atomic_file.write(directory / f"{INDEX_FILE}{suffix}", _index(rules), mode=0o644)
    atomic_file.write(directory / f"{RULES_FILE}{suffix}", rules.conf.encode("utf-8"), mode=0o644)


def _read(directory: Path, suffix: str) -> Rules | None:
    try:
        conf = (directory / f"{RULES_FILE}{suffix}").read_text(encoding="utf-8")
        document = json.loads((directory / f"{INDEX_FILE}{suffix}").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise StoreError("the kept virtual patches could not be read") from exc
    if not isinstance(document, dict) or document.get("sha256") != digest(conf):
        #
        # Two files, written one after the other: a pass that died between
        # them leaves two versions. Neither is used; the next pass writes both.
        #
        return None
    return Rules(str(document.get("version") or ""), conf, patches_of(document))


def described(state: State, rules: Rules) -> bool:
    """Whether the state is of these rules in force.

    It is written after them, so a pass that died between the two left the
    state of the version before (review 2026-12-22, V04).
    """

    return state.taken_at is not None and state.digest == _whole(rules)


def describe(state: State, rules: Rules, now: str) -> State:
    """The state of these rules in force."""

    return replace(
        state,
        version=rules.version,
        taken_at=now,
        digest=_whole(rules),
        patches=len(rules.patches),
        rules=sum(len(patch.ids) for patch in rules.patches),
    )


def keep(rules: Rules, state: State, now: str, directory: Path = STATE) -> State:
    """Put `rules` in force; the state that says so. Nothing is held after it.

    The source gives no date for a patch, so the day it came or changed is the
    day this manager saw it: none for the first version, which came whole.
    """

    before = kept(directory)
    if before is not None:
        had = {patch.name: patch for patch in before.patches}
        rules = replace(
            rules,
            patches=tuple(
                replace(
                    patch,
                    changed_at=had[patch.name].changed_at
                    if patch.name in had and had[patch.name].source == patch.source
                    else now,
                )
                for patch in rules.patches
            ),
        )
    _write(rules, directory, "")
    release_held(directory)
    return describe(nothing_held(state), rules, now)


def kept(directory: Path = STATE) -> Rules | None:
    """The rules in force, or None when none were taken."""

    return _read(directory, "")


def hold(rules: Rules, state: State, now: str, directory: Path = STATE) -> State:
    """Keep a much smaller version beside the one in force, until it is accepted."""

    _write(rules, directory, HELD_SUFFIX)
    return replace(
        state,
        held_at=now,
        held_version=rules.version,
        held_patches=len(rules.patches),
        held_digest=_whole(rules),
    )


def held(state: State, directory: Path = STATE) -> Rules | None:
    """The version the state says is held, or None: also when the files are of another.

    They are written before the state, so a pass that died between the two
    left a version nobody was shown (review 2026-12-22, V03).
    """

    if state.held_at is None:
        return None
    rules = _read(directory, HELD_SUFFIX)
    return rules if rules is not None and _whole(rules) == state.held_digest else None


def nothing_held(state: State) -> State:
    return replace(state, held_at=None, held_version="", held_patches=0, held_digest="")


def release_held(directory: Path = STATE) -> None:
    for name in (RULES_FILE, INDEX_FILE):
        (directory / f"{name}{HELD_SUFFIX}").unlink(missing_ok=True)


def check_time(held_at: str) -> None:
    try:
        datetime.fromisoformat(held_at)
    except ValueError as exc:
        raise StoreError("held_at is not a time this state wrote") from exc


def request_accept(held_at: str, directory: Path = STATE) -> None:
    """Ask the next pass to send the version held at `held_at` (*Accept*).

    Asked, not done, as for a blocklist: the state is the pass's to write, and
    the time names the version that was shown.
    """

    check_time(held_at)
    atomic_file.write(directory / ACCEPT_FILE, held_at.encode("ascii"), mode=0o600)


def accept_requested(state: State, now: str, directory: Path = STATE) -> State:
    """Do what `request_accept` asked, in a pass under its lock; a request for another version is dropped."""

    path = directory / ACCEPT_FILE
    try:
        asked = path.read_bytes().decode("ascii", "replace")
    except FileNotFoundError:
        return state
    waiting = held(state, directory)
    if waiting is not None and same_moment(state.held_at, asked):
        state = keep(waiting, state, now, directory)
        write_state(state, directory)
    path.unlink(missing_ok=True)
    return state


def same_moment(held_at: str | None, asked: str) -> bool:
    if held_at is None:
        return False
    try:
        return datetime.fromisoformat(held_at) == datetime.fromisoformat(asked)
    except ValueError:
        return False
