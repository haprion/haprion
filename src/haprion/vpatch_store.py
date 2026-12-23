"""Where the virtual patches live on the manager (B628, B633).

The rules are fetched by the manager and sent to the nodes as a file beside the
configuration, the way the blocklists are. They come from one source or more,
each of a kind this release knows how to read (`KINDS`), at an address that
can be changed. What is kept here:

    /etc/haprion/virtual-patching/settings.json    whether they are fetched, from where, how often
    /var/lib/haprion/virtual-patching/rules.conf   the rules in force, as the engine reads them
    /var/lib/haprion/virtual-patching/rules.json   what each of them is: name, CVEs, rule numbers
    /var/lib/haprion/virtual-patching/state.json   which sources they are of, and since when
    /var/lib/haprion/virtual-patching/sources/<source>/
        rules.conf, rules.json    the source's newest version that was taken
        *.held                    a much smaller version, waiting to be accepted
        state.json                when it was fetched or refused, and why
        hub/                      the source's files, by the SHA-256 it gives them

A `state.json` is written last. A pass that dies before it leaves the state of
the version before, and the next pass writes the same files again.

1.4.1 had one source, and its files where the rules in force are. They are that
source's until `move_in` has made them so, and again after a rollback to 1.4.1:
it writes a `state.json` that names no sources.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.parse
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime
from pathlib import Path

from haprion import atomic_file, blocklists, file_state
from haprion.proxy_model import PATCH_NAME

SCHEMA_VERSION = 1
SETTINGS = Path("/etc/haprion/virtual-patching/settings.json")
STATE = Path("/var/lib/haprion/virtual-patching")
STATE_FILE = "state.json"
RULES_FILE = "rules.conf"
INDEX_FILE = "rules.json"
HELD_SUFFIX = ".held"
ACCEPT_FILE = "accept"
SOURCES_DIRECTORY = "sources"
CACHE = "hub"
FETCH_HOURS = blocklists.FETCH_HOURS
DEFAULT_HOURS = 4
#
# What the converter writes at most, the rules and what they are together
# (`maxOutput` in tools/vpatch-engine/convert/main.go).
#
MAX_BYTES = 4 * 1024 * 1024


class StoreError(ValueError):
    """The settings, the state or the kept rules cannot be used."""


# - the sources --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Kind:
    """A source this release can read: one collection of a CrowdSec Hub."""

    id: str
    name: str
    collection: str
    url: str


CROWDSEC = "https://cdn-hub.crowdsec.net/crowdsecurity/master/"
#
# In the order they win in: a patch two of them have under one name and with
# different content is the first one's. The first is the one 1.4.1 had.
#
KINDS = (
    Kind("cves", "CrowdSec CVEs", "crowdsecurity/appsec-virtual-patching", CROWDSEC),
    Kind("wordpress", "CrowdSec WordPress CVEs", "crowdsecurity/appsec-wordpress", CROWDSEC),
)
KIND = {kind.id: kind for kind in KINDS}
MAIN = KINDS[0].id


@dataclass(frozen=True, slots=True)
class Source:
    """One source as Settings has it: which, from where and how often."""

    source: str
    url: str
    every_hours: int = DEFAULT_HOURS

    @property
    def kind(self) -> Kind:
        return KIND[self.source]


ONLY_MAIN: tuple[Source, ...] = (Source(MAIN, CROWDSEC),)


@dataclass(frozen=True, slots=True)
class Settings:
    enabled: bool = False
    sources: tuple[Source, ...] = ONLY_MAIN
    """At least one, each kind once, in the order of `KINDS`."""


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
    """What the refresh timer last did with one source, or with the sources put together.

    `failure` says which half an error is about: the source did not answer as
    it should (`source`), or its rules were not taken (`rules`). The rules in
    force stay in either case.

    Of the rules in force, the state has only what they are, `sources`, and why
    a newer version of a source could not be put together with the others
    (`failed_at`, `error`). It has never asked anybody, so 1.4.1, which reads it
    as its one source's after a rollback, asks for everything.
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
    #
    # A source's: the address it was last asked at, and how many of the patches
    # in force no other source has.
    #
    url: str = ""
    alone: int = 0
    #
    # The rules in force's: whose they are, by `Kind.id` with a space between.
    #
    sources: str = ""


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
    #
    # A kind this release does not know is a later release's, before a rollback
    # to this one: passed over, as its rules cannot be read here.
    #
    listed = document.get("sources")
    if isinstance(listed, list):
        listed = [
            entry for entry in listed if not isinstance(entry, dict) or entry.get("source") in KIND
        ] or None
    return checked_settings(document.get("enabled"), document.get("every_hours"), listed)


def checked_hours(value: object) -> int:
    if isinstance(value, bool) or value not in FETCH_HOURS:
        raise StoreError(blocklists.FETCH_HOURS_RULE)
    return int(str(value))


def checked_url(value: object, kind: Kind) -> str:
    """The address a source's index is under; CrowdSec's own where none is given.

    The nodes run what it serves and nothing in it is signed, so it is https,
    and what it says is worth what that host's certificate is.
    """

    if value is None or value == "":
        return kind.url
    if not isinstance(value, str):
        raise StoreError("the URL is not text")
    #
    # As it is kept, and what is kept passes here again: by the worker, the
    # helper and the timer.
    #
    value = blocklists.lower_scheme(value)
    value = value if value.endswith("/") else f"{value}/"
    if len(value) > blocklists.URL_MAX:
        raise StoreError("the URL is too long")
    if not value.isascii() or not value.isprintable() or " " in value:
        raise StoreError("the URL may hold only printable ASCII characters and no spaces")
    try:
        parsed = urllib.parse.urlsplit(value)
        named = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise StoreError("the URL does not name a host") from exc
    if parsed.scheme != "https" or not named:
        raise StoreError("the URL must start with https:// and name a host")
    if parsed.username is not None or parsed.password is not None:
        raise StoreError("the URL may not carry a username or password")
    if "?" in value or "#" in value:
        raise StoreError("the URL is of a directory: it may not have a ? or a #")
    return value


def checked_source(source: object, url: object, every_hours: object) -> Source:
    kind = KIND.get(source) if isinstance(source, str) else None
    if kind is None:
        raise StoreError(f"the source is {' or '.join(KIND)}")
    return Source(kind.id, checked_url(url, kind), checked_hours(every_hours))


def in_order(sources: Iterable[Source]) -> tuple[Source, ...]:
    """The sources as Settings keeps them: at least one, each kind once, in the order they win in."""

    given = list(sources)
    found = {source.source: source for source in given}
    if len(found) != len(given):
        raise StoreError("a source is listed twice")
    if not found:
        raise StoreError(
            "virtual patching has at least one source; its switch under Features turns it off"
        )
    return tuple(found[kind.id] for kind in KINDS if kind.id in found)


def checked_settings(enabled: object, every_hours: object, sources: object = None) -> Settings:
    """The settings as they are sent and kept; without `sources`, 1.4.1's one source."""

    if not isinstance(enabled, bool):
        raise StoreError("enabled is true or false")
    if sources is None:
        return Settings(enabled, (checked_source(MAIN, None, every_hours),))
    if not isinstance(sources, list) or not all(
        isinstance(entry, dict) and set(entry) == {"source", "url", "every_hours"}
        for entry in sources
    ):
        raise StoreError("sources is a list of source, url and every_hours")
    return Settings(
        enabled,
        in_order(
            checked_source(entry["source"], entry["url"], entry["every_hours"]) for entry in sources
        ),
    )


def asked_settings(parameters: Mapping[str, object]) -> Settings:
    """The settings of a request that is not to accept a version."""

    if "source" in parameters:
        raise StoreError("source goes with accept")
    return checked_settings(
        parameters.get("enabled"), parameters.get("every_hours"), parameters.get("sources")
    )


def settings_document(settings: Settings) -> dict[str, object]:
    """The settings as `checked_settings` takes them, with the interval 1.4.1 reads."""

    return {
        "enabled": settings.enabled,
        "every_hours": settings.sources[0].every_hours,
        "sources": [asdict(source) for source in settings.sources],
    }


def write_settings(settings: Settings, path: Path = SETTINGS) -> None:
    document = {"schema_version": SCHEMA_VERSION, **settings_document(settings)}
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


# - whose files -------------------------------------------------------------


def _from_before(state: State) -> bool:
    """Whether the state beside the rules in force is 1.4.1's, of its one source."""

    return state != State() and not state.sources


def home(source: str, directory: Path = STATE) -> Path:
    """Where a source's own files are; before `move_in`, the first one's are the rules in force."""

    if source == MAIN and _from_before(read_state(directory)):
        return directory
    return directory / SOURCES_DIRECTORY / source


def source_state(source: str, directory: Path = STATE) -> State:
    """A source's state for a reader, wherever its files are."""

    state = read_state(home(source, directory))
    return replace(state, alone=state.patches) if _from_before(read_state(directory)) else state


def move_in(directory: Path = STATE) -> None:
    """Make 1.4.1's files the first source's, with the rules in force left as they are.

    The state in `directory` is written last and is what says it is done: a
    pass that died on the way does the whole of it again.
    """

    state = read_state(directory)
    if not _from_before(state):
        return
    own = directory / SOURCES_DIRECTORY / MAIN
    own.mkdir(mode=0o755, parents=True, exist_ok=True)
    for name in (RULES_FILE, INDEX_FILE):
        if file_state.is_file(directory / name):
            atomic_file.write(own / name, (directory / name).read_bytes(), mode=0o644)
    if state.held_at is None:
        release_held(own)
    moved = (f"{RULES_FILE}{HELD_SUFFIX}", f"{INDEX_FILE}{HELD_SUFFIX}", ACCEPT_FILE, CACHE)
    for name in moved:
        if not file_state.exists(directory / name):
            continue
        if name == CACHE and file_state.exists(own / name):
            shutil.rmtree(own / name)
        atomic_file.move(directory / name, own / name)
    write_state(replace(state, url=KIND[MAIN].url, alone=state.patches), own)
    write_state(
        State(
            version=state.version,
            taken_at=state.taken_at,
            digest=state.digest,
            patches=state.patches,
            rules=state.rules,
            prepared_by=state.prepared_by,
            sources=MAIN,
        ),
        directory,
    )


def drop_others(settings: Settings, directory: Path = STATE) -> None:
    """The files of a source Settings no longer has, gone."""

    wanted = {source.source for source in settings.sources}
    root = directory / SOURCES_DIRECTORY
    if not file_state.exists(root):
        return
    for path in root.iterdir():
        if path.name not in wanted:
            shutil.rmtree(path)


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


def drop_held(state: State, directory: Path = STATE) -> State:
    """The state with nothing held: the version came from an address the source no longer has.

    *Accept* is of what its row shows, and the row shows the new address. The
    index is asked for whole next time: it is held again if it still has it.
    """

    if state.held_at is None:
        return state
    state = replace(nothing_held(state), etag="")
    write_state(state, directory)
    release_held(directory)
    return state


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
    if not file_state.exists(directory):  # a source that was removed, or never fetched
        raise StoreError("the source has no version held")
    atomic_file.write(directory / ACCEPT_FILE, held_at.encode("ascii"), mode=0o600)


def checked_accept(parameters: Mapping[str, object]) -> tuple[str, str]:
    """The time and the source of a request to accept; without a source, 1.4.1's one."""

    accept, source = parameters.get("accept"), parameters.get("source", MAIN)
    if not isinstance(accept, str) or not accept or set(parameters) - {"accept", "source"}:
        raise StoreError("accept is the time a version was held, with its source and nothing else")
    if not isinstance(source, str) or source not in KIND:
        raise StoreError(f"the source is {' or '.join(KIND)}")
    check_time(accept)
    return accept, source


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
