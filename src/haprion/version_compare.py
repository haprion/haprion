"""What publishing an earlier version again changes: that version against another (B635).

`version_diff` answers what a version changed when it was made. Somebody about
to go back asks something else: what of what is published now goes away, what
changes, and what comes back. A change made since and taken back since is no
part of the answer, so the two versions are compared with each other and never
a chain of versions.

Only what a revert takes from the version (`cli.revert_helper`): the proxies,
the network description, the cluster's settings, the path lists it carries and
the handwritten files, and besides them the WAF rule set and the countries'
networks, which come back as the version ran them (B366). The generated files
are made again for the nodes the cluster has now (B360); compared as they
stand they would announce changes that never happen.

Both versions are commits and neither ever changes, so the answer for a pair
never does.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from haprion import cluster_settings, crs, path_lists, version_diff
from haprion.git_command import git as _git
from haprion.managed_network import location as network_location
from haprion.managed_publish import MAPS_PREFIX, PLACEHOLDER, PROXY_PREFIX, WAF_PREFIX
from haprion.repo_snapshot import SNAPSHOT_PREFIXES
from haprion.version_diff import COMMIT, FileChange

NO_RENAMES = "--no-renames"
RULE_SET_PREFIX = f"{WAF_PREFIX}crs/"
COUNTRY_PREFIX = f"{MAPS_PREFIX}geo-"
#
# The files a revert takes from the version as they are.
#
SOURCES: tuple[str, ...] = (
    PROXY_PREFIX,
    network_location(),
    cluster_settings.LOCATION,
    path_lists.SNAPSHOT,
    *SNAPSHOT_PREFIXES,
)
#
# The parts that are one thing whatever happens to their file: a version from
# before a cluster had settings does not remove "the settings". In the order
# they are listed, after the proxies.
#
PARTS: tuple[tuple[str, str], ...] = (
    ("network", network_location()),
    ("settings", cluster_settings.LOCATION),
    ("path_lists", path_lists.SNAPSHOT),
)
KINDS = ("proxy", *(kind for kind, _path in PARTS), "rule_set", "countries", "handwritten")
REMOVED, CHANGED, ADDED = "removed", "changed", "added"
CHANGES = (REMOVED, CHANGED, ADDED)
_STATUS = {"deleted": REMOVED, "added": ADDED}


class NotAVersion(Exception):
    """A commit that is not one of the cluster's versions."""


@dataclass(frozen=True, slots=True)
class Change:
    """One thing that differs: a proxy, a handwritten file, or a part of the cluster."""

    kind: str
    #
    # The proxy's or the file's; empty for a part, which its kind names.
    #
    name: str
    change: str
    #
    # The newest of the versions between the two that touched it.
    #
    version: int
    #
    # The rule set's versions, from and to; empty for everything else.
    #
    detail: str = ""


@dataclass(frozen=True, slots=True)
class Comparison:
    from_version: int
    from_commit: str
    to_version: int
    to_commit: str
    changes: tuple[Change, ...]
    files: tuple[FileChange, ...]
    truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "from": {"version": self.from_version, "hash": self.from_commit},
            "to": {"version": self.to_version, "hash": self.to_commit},
            "changes": [asdict(change) for change in self.changes],
            "files": [change.as_dict() for change in self.files],
            "truncated": self.truncated,
        }


def _numbers(repo: Path) -> dict[str, int]:
    """Every version's number by its commit, counted as `version_history` counts them."""

    listing = _git(repo, "rev-list", "--first-parent", "--reverse", "HEAD").decode().split()
    return {commit: number for number, commit in enumerate(listing, start=1)}


def _touched(repo: Path, older: str, newer: str, numbers: Mapping[str, int]) -> dict[str, int]:
    """The newest version after `older`, up to `newer`, that touched each path."""

    raw = _git(
        repo,
        "log",
        "--first-parent",
        "--diff-merges=first-parent",
        NO_RENAMES,
        "--name-only",
        "-z",
        "--format=%x01%H",
        newer,
        f"^{older}",
        "--",
        *SOURCES,
        RULE_SET_PREFIX,
        MAPS_PREFIX,
    )
    found: dict[str, int] = {}
    version = 0
    for field in raw.decode("utf-8", "replace").split("\0"):
        text = field.removeprefix("\n")
        if text.startswith("\x01"):
            #
            # git ends the commit's own line with a NUL under -z, and puts a
            # newline before the first of its names.
            #
            version = numbers[text[1:].strip()]
        elif text:
            found.setdefault(text, version)
    return found


def _rule_set(repo: Path, commit: str) -> str:
    """The version of the rule set a version carries, or nothing when it carries none."""

    text = _git(repo, "show", f"{commit}:{RULE_SET_PREFIX}VERSION", allow_failure=True)
    found = text.decode("ascii", "replace").strip()
    return found if crs.VERSION.fullmatch(found) else ""


def changes(repo: Path, base: str, commit: str, touched: Mapping[str, int]) -> tuple[Change, ...]:
    """What differs from `base` to `commit`; `touched` is the version that last did, per path."""

    status = {
        path: _STATUS.get(kind, CHANGED)
        for kind, path, _old in version_diff.changed_paths(
            repo,
            base,
            commit,
            renames=NO_RENAMES,
            paths=(*SOURCES, RULE_SET_PREFIX, MAPS_PREFIX),
        )
        if Path(path).name != PLACEHOLDER
    }

    def newest(paths: list[str]) -> int:
        return max(touched[path] for path in paths)

    proxies = [
        Change("proxy", Path(path).stem, change, touched[path])
        for path, change in status.items()
        if path.startswith(PROXY_PREFIX)
    ]
    parts = [Change(kind, "", CHANGED, touched[path]) for kind, path in PARTS if path in status]
    #
    # Only where both versions have it. One that carries no rule set has no
    # proxy that uses the engine, and the proxies above say that already; a
    # country neither names any longer is the same.
    #
    rules = [path for path in status if path.startswith(RULE_SET_PREFIX)]
    before, after = (_rule_set(repo, base), _rule_set(repo, commit)) if rules else ("", "")
    if before and after:
        detail = f"{before} → {after}" if before != after else ""
        parts.append(Change("rule_set", "", CHANGED, newest(rules), detail))
    countries = [
        path
        for path, change in status.items()
        if path.startswith(COUNTRY_PREFIX) and change == CHANGED
    ]
    if countries:
        parts.append(Change("countries", "", CHANGED, newest(countries)))
    written = [
        Change("handwritten", path, change, touched[path])
        for path, change in status.items()
        if path.startswith(SNAPSHOT_PREFIXES)
    ]
    order = {change: place for place, change in enumerate(CHANGES)}
    return (
        *sorted(proxies, key=lambda entry: (order[entry.change], entry.name)),
        *parts,
        *sorted(written, key=lambda entry: (order[entry.change], entry.name)),
    )


def compare(repo: Path, base: str, commit: str) -> Comparison:
    """What going from version `base` to version `commit` changes."""

    if not COMMIT.fullmatch(base) or not COMMIT.fullmatch(commit):
        raise ValueError("a version is named by its full commit hash")
    numbers = _numbers(repo)
    for wanted in (base, commit):
        if wanted not in numbers:
            raise NotAVersion(f"{wanted[:12]} is not a version of this cluster")
    older, newer = sorted((base, commit), key=lambda wanted: numbers[wanted])
    files, truncated = version_diff.between(repo, base, commit, renames=NO_RENAMES, paths=SOURCES)
    return Comparison(
        from_version=numbers[base],
        from_commit=base,
        to_version=numbers[commit],
        to_commit=commit,
        changes=changes(repo, base, commit, _touched(repo, older, newer, numbers)),
        files=tuple(change for change in files if Path(change.path).name != PLACEHOLDER),
        truncated=truncated,
    )


#
# What each kind is called, where the kind and not a name says what it is.
#
NAMES = {
    "network": "Network description",
    "settings": "Cluster settings",
    "path_lists": "Path lists",
    "rule_set": "WAF rule set",
    "countries": "Country networks",
}


def named(kind: str, name: str, detail: str = "") -> str:
    """What a change is about, in words: the page and the terminal say the same."""

    label = NAMES.get(kind) or name
    return f"{label} {detail}" if detail else label


def said(change: str, *, back: bool) -> str:
    """What happens to it. Something an older version had *comes back*; a newer one's is added."""

    if change == ADDED:
        return "Comes back" if back else "Added"
    return "Removed" if change == REMOVED else "Changed"


def render(found: Comparison) -> str:
    """The comparison as a terminal reads it: what happens, then the files."""

    if not found.changes:
        return f"The same configuration as v{found.from_version}.\n"
    back = found.to_version < found.from_version
    lines = [
        (
            said(change.change, back=back),
            named(change.kind, change.name, change.detail),
            change.version,
        )
        for change in found.changes
    ]
    width = max(len(name) for _what, name, _version in lines)
    summary = "".join(
        f"{what:<11} {name:<{width}}  last changed in v{version}\n" for what, name, version in lines
    )
    return f"{summary}\n{version_diff.render_files(found.files, truncated=found.truncated)}"
