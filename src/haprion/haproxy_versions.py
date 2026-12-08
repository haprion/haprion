"""Which nodes run an older HAProxy than they should (Fas 16 punkt 3b).

Two rules, both from the manual's *Keeping HAProxy current*: a cluster's nodes
run one version, and the management host - whose `haproxy -c` validates every
candidate - is upgraded last, so it is never newer than a node. A validator
newer than a node can accept a directive that node then refuses.

The versions compared are what each node's running process reports on its
runtime socket and what `haproxy -v` names on this host, compared by their
upstream part (`3.4.6` of `3.4.6-1ppa1~resolute`). One implementation, read
by `haprion-status` and the dashboard alike.

And the packages beside it (26-10-09): HAProxy's own package, keepalived,
dnsdist, the WAF engine and the OpenSSL library, as each node reports them. A
node patched a day before its partner - on purpose, to try a release before
the second node gets it - is told apart from the other until both match. They
are compared as dpkg orders versions, the whole version and not its upstream
part: a security update often changes only the revision (`3.0.13-0ubuntu3.4`
to `3.0.13-0ubuntu3.5`), and a PPA rebuild only its suffix.

And haprion-node itself (26-10-29), against the node package the manager's
release carries rather than against the other nodes: the release says which
one the nodes should run.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from haprion import labels
from haprion.digits import is_digits

UPSTREAM = re.compile(r"\d+(?:\.\d+)*")

#
# The oldest HAProxy the generated configuration is written for, patch level
# included (26-12-04). 3.4.8 is the first release that carries a backend's own
# counters across a reload (haproxy/haproxy#3527, `guid.py`); on 3.4.0-3.4.7 a
# backend with a GUID shows the figures of the process before last. The one
# source: the installation steps (`HAPROXY_FLOOR` in install/node-lib.sh), the
# manager's validator, the deploy's check of the nodes and the documents are
# held to it by a test, so raising it is this line and whatever the gate names.
#
FLOOR = "3.4.8"

__all__ = [
    "CONFIGURE_ON_THE_NODE",
    "FLOOR",
    "UPGRADE_AND_PREPARE_ON_THE_NODE",
    "UPGRADE_ON_THE_NODE",
    "PACKAGES",
    "NodePackageStanding",
    "against_carried",
    "below_floor",
    "compare",
    "engine_behind",
    "engine_published",
    "newest",
    "upgrade_advice",
    "node_package_standing",
    "notes",
    "package_notes",
    "packages_behind",
    "upstream",
]

#
# The node status's `packages` keys, and how a note names each.
#
PACKAGES = {
    "haproxy": "HAProxy package",
    "keepalived": "keepalived",
    "dnsdist": "dnsdist",
    "waf_engine": "WAF engine",
    "openssl": "OpenSSL",
}


def upstream(version: object) -> str | None:
    """The upstream release a package version names, or None."""

    if not isinstance(version, str):
        return None
    found = UPSTREAM.match(version.strip())
    return found.group(0) if found else None


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def below_floor(version: object) -> str | None:
    """The upstream release a version names when it is older than `FLOOR`, or None.

    None too for a version that cannot be read: what could not be read is not
    judged here, and the caller says what is wrong with it in its own words.
    """

    found = upstream(version)
    if found is None or _key(found) >= _key(FLOOR):
        return None
    return found


NON_DIGITS = re.compile(r"\D*")
DIGITS = re.compile(r"\d*")


def _lead(pattern: re.Pattern[str], text: str) -> str:
    found = pattern.match(text)
    return found.group(0) if found else ""


def _order(character: str) -> int:
    """dpkg's weight of one non-digit character: `~` before the end, letters before the rest."""

    if character == "~":
        return -1
    if character.isalpha():
        return ord(character)
    return ord(character) + 256


def _compare_part(left: str, right: str) -> int:
    """dpkg's comparison of an upstream version or a revision."""

    while left or right:
        letters_left, letters_right = _lead(NON_DIGITS, left), _lead(NON_DIGITS, right)
        for index in range(max(len(letters_left), len(letters_right))):
            a = _order(letters_left[index]) if index < len(letters_left) else 0
            b = _order(letters_right[index]) if index < len(letters_right) else 0
            if a != b:
                return -1 if a < b else 1
        left, right = left[len(letters_left) :], right[len(letters_right) :]
        digits_left, digits_right = _lead(DIGITS, left), _lead(DIGITS, right)
        a, b = int(digits_left or 0), int(digits_right or 0)
        if a != b:
            return -1 if a < b else 1
        left, right = left[len(digits_left) :], right[len(digits_right) :]
    return 0


def compare(left: str, right: str) -> int:
    """-1, 0 or 1 as `dpkg --compare-versions` orders two package versions."""

    def split(version: str) -> tuple[int, str, str]:
        epoch, _, rest = version.partition(":") if ":" in version else ("0", "", version)
        upstream_part, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return (int(epoch) if is_digits(epoch) else 0), upstream_part, revision

    epoch_left, upstream_left, revision_left = split(left)
    epoch_right, upstream_right, revision_right = split(right)
    if epoch_left != epoch_right:
        return -1 if epoch_left < epoch_right else 1
    return _compare_part(upstream_left, upstream_right) or _compare_part(
        revision_left, revision_right
    )


def packages_behind(packages: Mapping[str, object]) -> dict[str, list[tuple[str, str]]]:
    """Per node, each package it runs an older version of than another node, with the newest.

    `packages` is each node's `packages` from its status. A package a node does
    not have is not judged - it reports nothing to compare - and neither is a
    node that reported no packages at all, an older node bundle.
    """

    behind: dict[str, list[tuple[str, str]]] = {}
    for key, label in PACKAGES.items():
        versions = {
            node: version
            for node, found in packages.items()
            if isinstance(found, Mapping) and isinstance(version := found.get(key), str) and version
        }
        if len(set(versions.values())) < 2:
            continue
        newest = max(versions.values(), key=_Version)
        for node, version in versions.items():
            if compare(version, newest) < 0:
                behind.setdefault(node, []).append((label, newest))
    return behind


def package_notes(packages: Mapping[str, object]) -> dict[str, list[str]]:
    """Per node, a sentence for each package it runs an older version of than another node."""

    return {
        node: [f"{label} older than {newest}" for label, newest in found]
        for node, found in packages_behind(packages).items()
    }


class _Version:
    """A package version that sorts as dpkg sorts them."""

    def __init__(self, version: str) -> None:
        self.version = version

    def __lt__(self, other: _Version) -> bool:
        return compare(self.version, other.version) < 0


def notes(
    running: Mapping[str, object],
    validator: object = None,
    packages: Mapping[str, object] | None = None,
    *,
    short: bool = False,
) -> dict[str, str]:
    """A sentence per node that is behind, keyed by node name; nodes that are fine are absent.

    `running` is each node's runtime version, as the status reports it. A node
    whose version is unknown is not judged: an unreachable node is already
    reported for what it is.
    """

    known = {name: found for name, value in running.items() if (found := upstream(value))}
    #
    # The newest any node runs, or the floor when every node is below it
    # (26-12-04): two nodes on the same 3.4.7 match each other and are both
    # behind, and the deploy refuses them for it.
    #
    newest = max([*known.values(), FLOOR], key=_key) if known else ""
    checked = upstream(validator)
    said: dict[str, str] = {}
    for name, version in known.items():
        if _key(version) < _key(newest):
            said[name] = f"Older than {newest}"
        elif checked is not None and _key(checked) > _key(version):
            said[name] = f"Manager validates with {checked}"
    #
    # The packages after, one line per node. A HAProxy process already said to
    # be behind says what its package would: the package's note is left out.
    #
    #
    # `short` names the packages only, for a table cell; the versions are then
    # the cell's title (`notes` again without it).
    #
    for name, older in packages_behind(packages or {}).items():
        if name in said:
            older = [entry for entry in older if entry[0] != PACKAGES["haproxy"]]
        if not older:
            continue
        lines = (
            [f"{labels.OLDER_PACKAGE}: {', '.join(label for label, _newest in older)}"]
            if short
            else [f"{label} older than {newest}" for label, newest in older]
        )
        said[name] = " · ".join([said[name], *lines] if name in said else lines)
    return said


def against_carried(installation: object, carried: object) -> tuple[str | None, int] | None:
    """How a node's haprion-node stands against the one the manager's release carries.

    `installation` is the node status's `installation`, `carried` the status
    summary's `node_package_version`. None when the two are the same, or when
    nothing can be said: the manager names no package, or dpkg on the node
    says none is installed. Otherwise the node's version and -1 or 1, older or
    newer, as dpkg orders them. A node that reports no version at all predates
    the field, and so runs an older package than any release that names one:
    that is (None, -1).
    """

    if not isinstance(carried, str) or not carried:
        return None
    if not isinstance(installation, Mapping) or "version" not in installation:
        return None, -1
    installed = installation["version"]
    if not isinstance(installed, str) or not installed:
        return None
    order = compare(installed, carried)
    return (installed, order) if order else None


#
# What is done about a package not configured, in the words the status and the
# check both say. `dpkg --configure` finishes one whose install script failed;
# one whose unpacking stopped (`half-installed`) it refuses, and says to
# reinstall it (review 26-10-29, AAA04).
#
UPGRADE_ON_THE_NODE = "run sudo apt upgrade on the node"
#
# When the package the node is to be upgraded to brings another preparation
# step than the one last run there, the step too, in one line to copy
# (26-12-08): the upgrade says so only after it.
#
UPGRADE_AND_PREPARE_ON_THE_NODE = "run  sudo apt upgrade && sudo haprion-node-prepare  on the node"
CONFIGURE_ON_THE_NODE = (
    "run sudo dpkg --configure -a on the node, or, if dpkg leaves it unconfigured, "
    "sudo apt install --reinstall haprion-node"
)


@dataclass(frozen=True)
class NodePackageStanding:
    """What is to be said about a node's haprion-node: `installed` is its version, if it says one."""

    kind: Literal["not configured", "older", "newer"]
    installed: str | None


def node_package_standing(installation: object, carried: object) -> NodePackageStanding | None:
    """How a node's haprion-node stands, as the dashboard, `haprion-status` and the check say it.

    A package dpkg did not configure first, whatever its version: its install
    script failed or its unpacking stopped, and CONFIGURE_ON_THE_NODE is what
    is to be done. Otherwise its version against the carried one's, as
    `against_carried` orders them. One reading for the three, which had a
    sentence each and read `configured` two ways and not at all (review
    26-10-29, AA03).
    """

    if isinstance(installation, Mapping) and installation.get("configured") is False:
        version = installation.get("version")
        if isinstance(version, str) and version:
            return NodePackageStanding("not configured", version)
    standing = against_carried(installation, carried)
    if standing is None:
        return None
    installed, order = standing
    return NodePackageStanding("newer" if order > 0 else "older", installed)


def newest(*versions: object) -> str | None:
    """The newest of the package versions given, as dpkg orders them; None when none is a version."""

    found = [version for version in versions if isinstance(version, str) and version]
    return max(found, key=_Version) if found else None


def engine_published(known: str) -> str:
    """How the CLI and the interface both name the engine a node is behind."""

    return f"{known} is published"


def engine_behind(engine: object, known: object) -> str | None:
    """The version of a node's WAF engine when it is older than `known`, else None.

    `engine` is the node status's `waf_engine`, `known` the newest engine
    version the manager knows: installed on it, or published in its apt lists.
    Nothing is said for an engine that is the same or newer, for one the node
    does not report (an older status script, or no engine installed), or when
    the manager names no version.
    """

    if not isinstance(known, str) or not known or not isinstance(engine, Mapping):
        return None
    installed = engine.get("version")
    if not isinstance(installed, str) or not installed or compare(installed, known) >= 0:
        return None
    return installed


def upgrade_advice(preparation: object, carried_step: object) -> str:
    """What to run on a node behind the manager's node package.

    `preparation` is the node status's, `carried_step` the status summary's
    `node_package_step`. The upgrade, and the step with it when the carried
    package's step differs from the one the node last ran. Without either
    digest - a node or a manager older than them - the upgrade alone, and the
    node asks for the step after it.
    """

    last_run = preparation.get("last_run") if isinstance(preparation, dict) else None
    if isinstance(last_run, str) and isinstance(carried_step, str) and last_run != carried_step:
        return UPGRADE_AND_PREPARE_ON_THE_NODE
    return UPGRADE_ON_THE_NODE
