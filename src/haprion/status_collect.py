"""One reading of a cluster, in the frozen status envelope.

This is the collecting half of `haprion-status`, kept apart from both the
command that prints it and the helper that runs it as root so it can be tested
against a cluster that answers in ways the real pair cannot be made to answer.

What it adds over the shell command it replaces
-----------------------------------------------
The nodes have always reported which release they run - `release.version` and
`release.hash` are in the node status envelope and have been since the schema
was frozen. Nothing read them. The only way to find out whether the nodes were
running what was published was to start `haprion-deploy`, which is the mutating
command: you had to reach for the thing that changes the cluster in order to
observe it.

So the comparison lives here now, and only the comparison. Whether a node is
current is decided by `ReleaseTarget.is_current` - the same call the deploy
matrix makes for the same question - because two readers deciding "in sync"
their own way is precisely how a status command and a deploy command end up
disagreeing about a cluster neither of them changed.

Why the node's own status is passed through unchanged
------------------------------------------------------
Everything under `status` is what the node said, forwarded as it arrived. A
manager that edits a node's answer before reporting it is a manager whose output
cannot be used to diagnose the node. The one exception is documented at
`_normalised`, and it converts a value rather than deciding anything with it.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from haprion import dnsdist_config, exit_codes, file_state, node_ssh
from haprion.certificates import AUTHORITY_DIRECTORY
from haprion.cluster_settings import LOCATION as SETTINGS_FILE
from haprion.cluster_status import (
    DNS_LISTENER_STOPPED,
    NO_ANSWER,
    VPATCH_ENGINE_STOPPED,
    WAF_ENGINE_STOPPED,
    addresses_current,
    forwarding_current,
    ipvs_current,
    node_findings,
    release_complete,
)
from haprion.config import NETWORK_FILE, DeployIdentity, Node
from haprion.deploy_plan import NodeObservation, ReleaseTarget, VipState
from haprion.digits import is_digits
from haprion.envelope import Message, envelope
from haprion.generate import BLOCKLISTS_DIRECTORY, NODE_CERTIFICATE_DIR, is_table_section
from haprion.git_command import GitError, files_with
from haprion.object_manifest import (
    CHANGED,
    CURRENT,
    MANIFEST_FILE,
    Difference,
    Manifest,
    compare,
    worst,
)
from haprion.object_manifest import parse as parse_manifest
from haprion.objects import PROXY_PREFIX
from haprion.proxy_model import ModelError, read_document
from haprion.release_layout import CRT_LIST_TARGET, parse_release_file
from haprion.repo_snapshot import read_tree_files
from haprion.traffic_stream import TRAFFIC_LOG_SOCKET

OPERATION = "status"


#
# The top level of schemas/v1/haprion-status.schema.json#/$defs/node_status. A
# response missing any of these cannot be reported on without guessing, so it is
# refused as a node status rather than partially believed.
#
REQUIRED_NODE_STATUS_KEYS = frozenset(
    {
        "schema_version",
        "node",
        "cluster",
        "haproxy",
        "keepalived",
        "vip",
        "ip_nonlocal_bind",
        "release",
        "config_validation",
        "stats_ok",
        "runtime",
        "certificates",
    }
)


#
# The whole status read, not just the connection. `ConnectTimeout` bounds the
# handshake; a node that connects and then never answers would otherwise hold
# a poll - or a deploy's reading, with the cluster lock taken - for as long as
# the TCP session lives. A read is safe to abandon: nothing on the node changes
# because the manager stopped listening. Generous, because a busy node is not a
# broken one.
#
STATUS_TIMEOUT_SECONDS = 60


@dataclass(frozen=True, slots=True)
class NodeResponse:
    """What asking one node produced, before anything is believed about it."""

    exit_code: int
    stdout: str
    # What the node said on the way, where a caller keeps it (a join, B317).
    stderr: str = ""


type ReadNode = Callable[[Node], NodeResponse]


def ask_node(node: Node, identity: DeployIdentity) -> NodeResponse:
    """One node's status, as it answered. Its stderr is not the operator's.

    The status account is a forced command: connecting is the whole request, and
    what comes back on stdout is the answer. stderr is kept for a command that
    ran and failed (`_node_result` shows what it said); for ssh's own failure,
    exit 255, it is not shown, since a connection failure is already an exit
    code.
    """

    try:
        completed = node_ssh.run_bounded(
            node_ssh.ssh_argv(
                identity.key,
                identity.user,
                node.mgmt_host,
                connect_timeout=node_ssh.STATUS_CONNECT_TIMEOUT_SECONDS,
            ),
            timeout=STATUS_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return NodeResponse(exit_code=exit_codes.TIMED_OUT, stdout="")
    return NodeResponse(
        exit_code=completed.returncode, stdout=completed.stdout, stderr=completed.stderr
    )


def read_target(publish_path: Path, node_path: str) -> ReleaseTarget | None:
    """The published release the nodes are supposed to be running.

    Read inside the privilege boundary rather than accepted from a caller. It
    decides which nodes a deploy skips as already current and which nodes a
    status reports as current, so a caller-supplied one would let an
    unprivileged process choose both what root does not touch and what the
    operator is told is in sync.
    """

    stamp = publish_path / "current" / node_path / "RELEASE"
    try:
        fields = parse_release_file(stamp.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None
    version, commit = fields.get("version"), fields.get("hash")
    if not version or not is_digits(version) or not commit:
        return None
    return ReleaseTarget(version=int(version), hash=commit)


#
# A release is named by its commit, and this is the only shape that name may
# have. The name arrives in a node's own status document, so it crosses the
# privilege boundary as text a node chose: root opens a path built from it, and
# a node answering with a traversal would otherwise decide which file root
# reads. Refused rather than sanitised - a name that is not a commit is not a
# release this manager published.
#
RELEASE_NAME = re.compile(r"^[0-9a-f]{7,64}$")


def read_waf_published(publish_path: Path, node_path: str) -> bool | None:
    """Whether the published release carries WAF rules; None when it cannot be read.

    The question a node's engine state is measured against (review 2026-10-04
    F3): a stopped engine is normal on a cluster without rules and a fault on
    one with them, and only the published tree - read here, inside the
    privilege boundary - says which.
    """

    return _carries(publish_path, node_path, "waf/coraza.yaml")


def read_vpatch_published(publish_path: Path, node_path: str) -> bool | None:
    """The same for virtual patching and its own engine (B628)."""

    return _carries(publish_path, node_path, "waf/vpatch.yaml")


def read_dns_published(publish_path: Path, node_path: str) -> bool | None:
    """Whether the published release carries a dns listener; None when it cannot be read.

    `read_waf_published`'s question for dnsdist (B249): stopped is normal on a
    cluster without a dns object and a fault on one with them.
    """

    return _carries(publish_path, node_path, "dns/dnsdist.conf")


def _carries(publish_path: Path, node_path: str, name: str) -> bool | None:
    """Whether the published release has the file `name`; None when it cannot be read."""

    node_root = publish_path / "current" / node_path
    try:
        if not file_state.is_file(node_root / "RELEASE"):
            return None
        return file_state.is_file(node_root / name)
    except OSError:
        return None


def read_traffic_published(publish_path: Path, node_path: str) -> bool | None:
    """Whether the published release logs to the traffic socket; None when it cannot be read.

    The question `haprion-pull-deploy` asks of a candidate (B403), asked here
    of what is published so a node whose package cannot ask it is not sent a
    release it would install and then drop every traffic record under.
    """

    node_root = publish_path / "current" / node_path
    needle = f"log {TRAFFIC_LOG_SOCKET} "
    try:
        if not file_state.is_file(node_root / "RELEASE"):
            return None
        #
        # Both places HAProxy reads: the core's haproxy.cfg and what the
        # generator writes under conf.d, as haprion-node-status reads them.
        #
        paths = [node_root / "haproxy.cfg", *file_state.files_under(node_root / "conf.d")]
        for path in paths:
            if file_state.is_file(path) and needle in path.read_text(
                encoding="utf-8", errors="replace"
            ):
                return True
        return False
    except OSError:
        return None


@dataclass(frozen=True, slots=True)
class PublishedReferences:
    """The files on the nodes the published release names: what its deploy is judged against.

    `certificates` and `authorities` are None when the release names the
    certificate directory in a form these words do not read - a directory,
    a `crt-base`, a hand-written path of another shape: the deploy then asks
    for every certificate and CA the cluster carries, as it always did
    (code review 26-12-12, A2).
    """

    blocklists: frozenset[str]
    certificates: frozenset[str] | None
    authorities: frozenset[str] | None


_BLOCKLIST_USE = re.compile(re.escape(BLOCKLISTS_DIRECTORY) + r"/([^/\s]+)\.lst\b")
#
# Every mention of the certificate directory, to the end of its word, and the
# one shape a word may have: a file of the cluster's (`<ID>.pem`, the
# generator's form and the one advanced config is held to) or a CA file under
# `ca/`. Any other word - the directory itself loads every file in it - is a
# release whose certificates cannot be told from its text.
#
_CERTIFICATE_USE = re.compile(re.escape(NODE_CERTIFICATE_DIR) + r"""([^\s"'\],;]*)""")
_CERTIFICATE_FILE = re.compile(
    "/(?:(?P<ca>" + re.escape(AUTHORITY_DIRECTORY) + r")/)?(?P<id>[a-z0-9][a-z0-9._-]{0,254})\.pem"
)
_BASE_DIRECTIVE = re.compile(r"^\s*(?:crt-base|ca-base)\b", re.MULTILINE)


def read_references_published(publish_path: Path, node_path: str) -> PublishedReferences | None:
    """What the published release names on the nodes; None when it cannot be read.

    The words HAProxy reads them by, in every file of the release HAProxy
    reads: the core's haproxy.cfg, what the generator writes under conf.d, and
    the certificate lists the bind lines name. Blocklists are the
    `-f <directory>/<name>.lst` lines; certificates and CA files their paths
    under the node's certificate directory, also those advanced config writes.
    A file nothing names is one the release never opens, whether or not a
    node has it yet.
    """

    node_root = publish_path / "current" / node_path
    try:
        if not file_state.is_file(node_root / "RELEASE"):
            return None
        lists: set[str] = set()
        certificates: set[str] = set()
        authorities: set[str] = set()
        readable = True
        paths = [
            node_root / "haproxy.cfg",
            *file_state.files_under(node_root / "conf.d"),
            *file_state.files_under(node_root / CRT_LIST_TARGET),
        ]
        for path in paths:
            if not file_state.is_file(path):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            lists.update(_BLOCKLIST_USE.findall(text))
            if _BASE_DIRECTIVE.search(text):
                readable = False
            for tail in _CERTIFICATE_USE.findall(text):
                named = _CERTIFICATE_FILE.fullmatch(tail)
                if named is None:
                    readable = False
                elif named["ca"]:
                    authorities.add(named["id"])
                else:
                    certificates.add(named["id"])
    except OSError:
        return None
    return PublishedReferences(
        blocklists=frozenset(lists),
        certificates=frozenset(certificates) if readable else None,
        authorities=frozenset(authorities) if readable else None,
    )


@dataclass(frozen=True, slots=True)
class PublishedName:
    """A dns server published by name (B252): the name, and the address it was given."""

    pool: str
    host: str
    address: str


PUBLISHED_SERVER = re.compile(
    r'^newServer\(\{address="(?P<address>[^"]+)", name="(?P<pool>[^"/]+)/[^"]+".*\}\) -- '
    + re.escape(dnsdist_config.NAMED)
    + r"(?P<host>\S+)$"
)
MAX_DNS_CONF_BYTES = 4 * 1024 * 1024


def read_dns_names(publish_path: Path, node_path: str) -> tuple[PublishedName, ...]:
    """The dns servers the published release names, as written beside their addresses."""

    path = publish_path / "current" / node_path / "dns" / dnsdist_config.FILE
    try:
        if not file_state.is_file(path) or path.stat().st_size > MAX_DNS_CONF_BYTES:
            return ()
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ()
    found = []
    for line in text.splitlines():
        match = PUBLISHED_SERVER.match(line)
        if match is None:
            continue
        endpoint = match["address"]
        address = (
            endpoint[1:].split("]", 1)[0]
            if endpoint.startswith("[")
            else endpoint.rsplit(":", 1)[0]
        )
        found.append(PublishedName(pool=match["pool"], host=match["host"], address=address))
    return tuple(found)


DNS_SERVER_MOVED = "dns_server_moved"

#
# The helper's sentence for each engine finding `cluster_status` names.
#
ENGINE_WARNING = {
    WAF_ENGINE_STOPPED: "the WAF engine is not running on {node}",
    VPATCH_ENGINE_STOPPED: "the virtual patching engine is not running on {node}",
    DNS_LISTENER_STOPPED: "dnsdist is not running on {node}",
}


def moved_message(name: PublishedName, now: str) -> str:
    """What the warning says. `moved_pool` reads the pool back out of it."""

    return (
        f"{name.host} {now}, not {name.address} as published for pool {name.pool}; "
        f"look it up again on its object"
    )


MOVED_POOL = re.compile(r" as published for pool (?P<pool>[^;]+);")


def moved_pool(message: str) -> str | None:
    found = MOVED_POOL.search(message)
    return found["pool"] if found else None


def dns_servers_moved(
    names: tuple[PublishedName, ...], resolve: dnsdist_config.Lookup | None = None
) -> list[Message]:
    """A server published by name whose name no longer gives the published address (B252).

    The release keeps the address the name had when its object was saved, which
    is the point - dnsdist does not depend on DNS to start - and also the cost: a
    server that moved is not followed until the object is saved again (*Look up
    again*) and published.
    Asked on every status read, with the same resolver the save used (B261).
    """

    warnings = []
    for name in names:
        try:
            now = (resolve or dnsdist_config.lookup)(name.host)
        except dnsdist_config.Unresolved:
            now = "no longer resolves to one address"
        else:
            if now == name.address:
                continue
            now = f"now resolves to {now}"
        warnings.append(Message(code=DNS_SERVER_MOVED, message=moved_message(name, now)))
    return warnings


#
# The names are asked with this host's resolver, one after the other and with no
# limit of its own: a resolver that does not answer costs each name its whole
# timeout. They are asked beside the nodes and given this long in all; a name
# not looked up in time says nothing in this reading (review 2026-10-30, E10).
#
DNS_LOOKUP_BUDGET_SECONDS = 5


def _dns_servers_moved_beside(
    names: tuple[PublishedName, ...], resolve: dnsdist_config.Lookup | None
) -> tuple[threading.Thread, list[Message]]:
    found: list[Message] = []

    def ask() -> None:
        for name in names:
            found.extend(dns_servers_moved((name,), resolve))

    thread = threading.Thread(target=ask, name="dns-lookups", daemon=True)
    thread.start()
    return thread, found


UNKNOWN = "unknown"


def read_manifest(publish_path: Path, *, release: str | None = None) -> Manifest | None:
    """What one release says its objects amount to, or nothing at all.

    `release` names a release directory; without it the answer is the published
    release, read through `current` so it is whatever the nodes are being told
    to run right now.

    Nothing for a release that has no manifest, and every release published
    before manifests existed is one. The caller reports unknown, which is the
    difference this whole comparison exists to preserve: not knowing is not the
    same as being in sync.
    """

    if release is None:
        path = publish_path / "current" / MANIFEST_FILE
    elif RELEASE_NAME.fullmatch(release):
        path = publish_path / "releases" / release / MANIFEST_FILE
    else:
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return parse_manifest(text)


def _object_states(publish_path: Path, results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Per object, whether every node is serving the published version of it.

    The question a row on a page asks, and one the cluster's release state
    cannot answer: a release carries every object, so "the nodes are behind"
    is true of objects nobody touched. Two manifests answer it per object
    instead, and the entrance somebody used and how long ago they used it stop
    being part of the answer.

    Unknown wherever the comparison could not be made - no published manifest,
    a node that did not say what it runs, a release with no manifest, one that
    could not be read. Unknown loses to `changed`, because a node that is
    demonstrably behind decides the answer whatever a second node could not
    tell us, and it beats `current`, because agreement among the nodes that
    could be read is not agreement.
    """

    published = read_manifest(publish_path)
    if published is None:
        return {}

    cache: dict[str, Manifest | None] = {}
    readings: dict[str, list[Difference]] = {name: [] for name in published.objects}
    unreadable = False

    for entry in results:
        if not entry["status_ok"]:
            unreadable = True
            continue
        observed = _mapping(_mapping(entry["status"]).get("release")).get("hash")
        if not isinstance(observed, str):
            unreadable = True
            continue
        if observed not in cache:
            cache[observed] = read_manifest(publish_path, release=observed)
        manifest = cache[observed]
        if manifest is None:
            unreadable = True
            continue
        for name, difference in compare(published, manifest).items():
            readings[name].append(difference)

    states: dict[str, dict[str, Any]] = {}
    for name, differences in readings.items():
        verdict = worst(differences)
        if verdict is None or (unreadable and verdict.state == CURRENT):
            states[name] = {"state": UNKNOWN, "parts": []}
        else:
            states[name] = {"state": verdict.state, "parts": list(verdict.parts)}
    return states


#
# The two documents a cluster has one of, by what the interface calls them.
#
DOCUMENTS = {"network": str(NETWORK_FILE), "settings": SETTINGS_FILE}


def read_documents(config_path: Path, commit: str) -> Mapping[str, bytes | None] | None:
    """The cluster's two documents as `commit` holds them; None when it cannot be read.

    A release is named by the commit of the configuration repository it was
    built from, so the repository answers for every release still in its
    history, also those published before manifests existed. A document the
    commit does not have is None in the answer: written for the first time, or
    taken away, it differs from one that is there.
    """

    if not RELEASE_NAME.fullmatch(commit):
        return None
    try:
        files = read_tree_files(config_path, commit, tuple(DOCUMENTS.values()))
    except (GitError, OSError, ValueError):
        return None
    return {name: files.get(path) for name, path in DOCUMENTS.items()}


def _document_states(
    config_path: Path, target: ReleaseTarget | None, results: list[dict[str, Any]]
) -> dict[str, dict[str, str]]:
    """Per document, whether every node runs a release made with the published one.

    `_object_states`' question about the network and the settings, which no
    manifest carries, with its rules: a node demonstrably on another document
    decides whatever a second one could not tell, and agreement among the
    nodes that could be read is not agreement.
    """

    published = None if target is None else read_documents(config_path, target.hash)
    if target is None or published is None:
        return {}

    cache: dict[str, Mapping[str, bytes | None] | None] = {target.hash: published}
    changed: set[str] = set()
    unreadable = False
    for entry in results:
        observed = _mapping(_mapping(entry["status"]).get("release")).get("hash")
        if not entry["status_ok"] or not isinstance(observed, str):
            unreadable = True
            continue
        if observed not in cache:
            cache[observed] = read_documents(config_path, observed)
        documents = cache[observed]
        if documents is None:
            unreadable = True
            continue
        changed.update(name for name in DOCUMENTS if documents[name] != published[name])
    return {
        name: {"state": CHANGED if name in changed else UNKNOWN if unreadable else CURRENT}
        for name in DOCUMENTS
    }


def closed_sites(config_path: Path, commit: str) -> frozenset[str] | None:
    """The objects `commit` holds with their site out of service; None when it cannot be read.

    Asked on every status read, so git finds the few documents that have the
    word and only those are read: ten thousand objects are not parsed for it.
    """

    if not RELEASE_NAME.fullmatch(commit):
        return None
    try:
        #
        # A backslash too: a quoted key may spell the word with an escape.
        #
        paths = files_with(config_path, commit, ("maintenance", "\\"), PROXY_PREFIX)
        files = read_tree_files(config_path, commit, paths) if paths else {}
    except (GitError, OSError, ValueError):
        return None
    closed = set()
    for path, document in files.items():
        name = path.removeprefix(PROXY_PREFIX).removesuffix(".yaml")
        try:
            #
            # What it says, not whether this release would accept it: a node may
            # run one an older release published.
            #
            if read_document(name, document).get("maintenance") is not None:
                closed.add(name)
        except ModelError:
            continue
    return frozenset(closed)


def _out_of_service(config_path: Path, results: list[dict[str, Any]]) -> list[str] | None:
    """The objects whose visitors get the maintenance page, by what the nodes run.

    From the releases the nodes say they run and not from the published one: a
    site put out of service and not deployed still serves, and one taken back
    and not deployed is still closed. Every node that could be read has to
    agree. None when no node's release could be read.
    """

    cache: dict[str, frozenset[str] | None] = {}
    found: list[frozenset[str]] = []
    for entry in results:
        observed = _mapping(_mapping(entry["status"]).get("release")).get("hash")
        if not entry["status_ok"] or not isinstance(observed, str):
            continue
        if observed not in cache:
            cache[observed] = closed_sites(config_path, observed)
        closed = cache[observed]
        if closed is not None:
            found.append(closed)
    return sorted(frozenset.intersection(*found)) if found else None


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _normalised(status: Mapping[str, Any]) -> dict[str, Any]:
    """The node's status, with a numeric release version made a number, and no table section as a pool.

    The frozen schema types `release.version` as an integer; the node writes the
    RELEASE stamp as text and reports the field as it read it, so a conforming
    node still produces `"18"`. That is the delta CONTRACT.md records, and it is
    closed here rather than on the nodes because the manager is what owes the
    frozen contract - changing six node scripts to fix the manager's output
    would be a node-side migration for a manager-side problem.

    Only an all-digit string is converted. Anything else is left exactly as the
    node sent it: a version this cannot read is a fact about the node worth
    seeing, not something to repair on its behalf.
    """

    copy = dict(status)
    #
    # A table section is no pool (B520). A node whose `haprion-node-status`
    # predates path limits reports their sections as pools, and every page and
    # command that reads pools here would show a card of a pool that never
    # carries anything; the node's own script leaves them out once it knows
    # the shape, and this keeps an older node's answer the same.
    #
    servers = copy.get("servers")
    if isinstance(servers, list):
        copy["servers"] = [
            entry
            for entry in servers
            if not (isinstance(entry, Mapping) and is_table_section(str(entry.get("backend", ""))))
        ]
    release = copy.get("release")
    if isinstance(release, Mapping):
        version = release.get("version")
        if isinstance(version, str) and is_digits(version):
            copy["release"] = {**release, "version": int(version)}
    return copy


SSH_FAILED = 255
STDERR_LINE_CHARS = 200
STDERR_DETAIL_CHARS = 2000


def _said(stderr: str) -> str:
    """What a node's command said on stderr, as printable lines and cut short."""

    text = "".join(c if c == "\n" or c.isprintable() else " " for c in stderr).strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    joined = "\n".join(lines)
    return joined if len(joined) <= STDERR_DETAIL_CHARS else joined[:STDERR_DETAIL_CHARS] + " […]"


def _headline(said: str) -> str:
    """The line of what a command said that names the trouble.

    The first line, except for a Python traceback, whose first line is always
    "Traceback (most recent call last):" and whose last is the exception.
    """

    lines = said.splitlines()
    if not lines:
        return ""
    line = lines[-1] if lines[0].startswith("Traceback") else lines[0]
    return line[:STDERR_LINE_CHARS]


def _node_result(
    node: Node, response: NodeResponse, target: ReleaseTarget | None
) -> tuple[dict[str, Any], Message | None]:
    """One node, as the envelope describes it, plus the warning it earned."""

    entry: dict[str, Any] = {
        "name": node.name,
        "mgmt_host": node.mgmt_host,
        "reachable": False,
        "status_ok": False,
        "status": None,
        "current": None,
        "error": None,
    }

    #
    # ssh says 255 for its own failure; any other code is the node's command,
    # which ran and failed: the node is reachable and its status is not usable,
    # and what it said on stderr is the reason (review 2026-10-30, E3).
    #
    if response.exit_code not in (0, SSH_FAILED, exit_codes.TIMED_OUT):
        said = _said(response.stderr)
        entry["reachable"] = True
        entry["error"] = {
            "code": "node_status_invalid",
            "message": f"the status command failed on the node (exit {response.exit_code})"
            + (f": {_headline(said)}" if said else ""),
            "node": node.name,
            "details": {"exit_code": response.exit_code, **({"stderr": said} if said else {})},
        }
        return entry, Message(
            code="node_status_invalid",
            message=f"{node.name}: the status command failed on the node",
            node=node.name,
        )

    if response.exit_code != 0:
        entry["error"] = {
            "code": "ssh_unreachable",
            "message": (
                f"{NO_ANSWER} {STATUS_TIMEOUT_SECONDS} seconds"
                if response.exit_code == exit_codes.TIMED_OUT
                else f"SSH failed with exit {response.exit_code}"
            ),
            "node": node.name,
            "details": None,
        }
        return entry, Message(
            code="ssh_unreachable", message=f"{node.name} is unreachable", node=node.name
        )

    entry["reachable"] = True

    try:
        status = node_ssh.parse_json(response.stdout)
    except ValueError:
        entry["error"] = {
            "code": "node_status_invalid_json",
            "message": "node responded but status JSON could not be parsed",
            "node": node.name,
            "details": None,
        }
        return entry, Message(
            code="node_status_invalid_json",
            message=f"{node.name} returned a status that is not JSON",
            node=node.name,
        )

    #
    # A node status arrives from a machine this host does not control, and "the
    # JSON parsed" is not "the status is valid": null parses, and so does a
    # list. Treating those as valid used to crash the derivation below with an
    # unhandled AttributeError - no JSON on stdout, a traceback on stderr, and
    # haprion-deploy reporting "did not return valid JSON" instead of degrading
    # to a partial run.
    #
    if not isinstance(status, dict) or not set(status) >= REQUIRED_NODE_STATUS_KEYS:
        entry["error"] = {
            "code": "node_status_invalid",
            "message": "node responded with JSON that is not a node status",
            "node": node.name,
            "details": None,
        }
        return entry, Message(
            code="node_status_invalid",
            message=f"{node.name} returned JSON that is not a node status",
            node=node.name,
        )

    entry["status_ok"] = True
    entry["status"] = _normalised(status)

    #
    # None means "not compared", and it has three causes that must not be
    # reported as being in sync: nothing is published for this cluster, the node
    # did not say which release it runs, or it said nothing about a component
    # the release owns.
    #
    # The comparison is `ReleaseTarget.is_current` itself rather than a hash
    # test written out again here. This module used to do the second, and the
    # difference stopped being cosmetic the moment "current" grew to mean more
    # than one component: a status that answered from the hash alone would call
    # a half-way node converged while the deploy it is meant to inform would
    # still have work to do on it.
    #
    if target is not None:
        observed = _mapping(entry["status"].get("release")).get("hash")
        entry["current"] = target.is_current(
            NodeObservation(
                name=str(entry["name"]),
                status_ok=True,
                release_hash=observed if isinstance(observed, str) else None,
                addresses_current=addresses_current(_mapping(entry["status"])),
                ipvs_current=ipvs_current(_mapping(entry["status"])),
                forwarding_current=forwarding_current(_mapping(entry["status"])),
                release_complete=release_complete(_mapping(entry["status"])),
            )
        )

    return entry, None


def _owner_without_keepalived(results: list[dict[str, Any]], vip: str) -> None:
    """Decide ownership for a node that has no keepalived.conf (B313).

    Such a node cannot name the address - it is named in keepalived.conf - so
    it answers `null`, and one `null` blocks every deploy as UNKNOWN. That is
    the right answer when the configuration exists and could not be read, and
    the wrong one before the product's first deploy, which is what writes the
    file: the deploy that would end the state was refused for being in it.
    The manager knows the address, and the node says which addresses it
    carries; a node that carries it owns it, one that does not does not. Only
    `missing` is judged here - a file somebody wrote and the node could not
    read stays unknown.
    """

    for entry in results:
        if not entry["status_ok"]:
            continue
        status = _mapping(entry["status"])
        reported = status.get("vip")
        carried = reported.get("carried") if isinstance(reported, dict) else None
        if (
            isinstance(reported, dict)
            and reported.get("owner") is None
            and _mapping(status.get("keepalived")).get("configured") == "missing"
            and isinstance(carried, list)
        ):
            reported["owner"] = vip in carried


def _vip_state(results: list[dict[str, Any]]) -> tuple[VipState, list[str], list[str]]:
    owners: list[str] = []
    unknown: list[str] = []

    for entry in results:
        if not entry["status_ok"]:
            continue
        owner = _mapping(_mapping(entry["status"]).get("vip")).get("owner")
        if owner is True:
            owners.append(str(entry["name"]))
        elif owner is None:
            unknown.append(str(entry["name"]))

    #
    # Two owners seen is split brain whatever else could not be read: a node
    # that did not answer cannot make an observed conflict any safer (review
    # 2026-10-03, F1). Before INCOMPLETE, which every deploy lets through.
    #
    if len(owners) > 1:
        return VipState.SPLIT_BRAIN, owners, unknown
    if any(not entry["status_ok"] for entry in results):
        return VipState.INCOMPLETE, owners, unknown
    if unknown:
        return VipState.UNKNOWN, owners, unknown
    if not owners:
        return VipState.NO_OWNER, owners, unknown
    return VipState.SINGLE_OWNER, owners, unknown


def _release_state(results: list[dict[str, Any]], target: ReleaseTarget | None) -> str:
    """The cluster's answer to "are the nodes running what is published".

    Four states rather than a boolean, because the three ways of not being able
    to say yes are different actions for whoever is reading. `unknown` means
    nothing is published or no node said what it runs; `incomplete` means at
    least one node could not be read, so `converged` cannot be claimed for the
    pair even if the node that did answer is current.
    """

    if target is None:
        return "unknown"
    states = [entry["current"] for entry in results]
    if any(state is None for state in states):
        return "incomplete" if any(state is not None for state in states) else "unknown"
    return "converged" if all(states) else "behind"


@dataclass(frozen=True, slots=True)
class StatusReport:
    result: dict[str, Any]
    warnings: tuple[Message, ...]
    valid_nodes: int
    configured_nodes: int

    @property
    def exit_code(self) -> int:
        if self.valid_nodes == self.configured_nodes:
            return exit_codes.OK
        return exit_codes.PARTIAL if self.valid_nodes > 0 else exit_codes.UNAVAILABLE

    def as_envelope(self, cluster: str, *, request_id: str) -> dict[str, Any]:
        if self.valid_nodes == 0:
            return envelope(
                operation=OPERATION,
                outcome="failed",
                cluster=cluster,
                result=self.result,
                request_id=request_id,
                warnings=self.warnings,
                error=Message(code="status_unavailable", message="no node returned usable status"),
            )
        if self.valid_nodes < self.configured_nodes:
            return envelope(
                operation=OPERATION,
                outcome="partial",
                cluster=cluster,
                result=self.result,
                request_id=request_id,
                warnings=self.warnings,
            )
        return envelope(
            operation=OPERATION,
            outcome="done",
            cluster=cluster,
            result=self.result,
            request_id=request_id,
            warnings=self.warnings,
        )


def collect(
    nodes: tuple[Node, ...],
    read_node: ReadNode,
    *,
    target: ReleaseTarget | None,
    publish_path: Path | None = None,
    config_path: Path | None = None,
    waf_published: bool | None = None,
    vpatch_published: bool | None = None,
    dns_published: bool | None = None,
    dns_names: tuple[PublishedName, ...] = (),
    resolve: dnsdist_config.Lookup | None = None,
    vip: str | None = None,
) -> StatusReport:
    """Ask every node, then say what the pair adds up to.

    `publish_path` is what makes the per-object answer possible: the manifests
    being compared are two releases in that tree, and reading them is a root
    reading of the published directory rather than anything a node is asked.
    Left out by a caller that only wants the cluster's own state - the deploy
    loop measures a rollout, and the objects it carries are the same objects
    either way. `config_path`, the configuration repository, does the same for
    the network and the settings.
    """

    results: list[dict[str, Any]] = []
    warnings: list[Message] = []

    #
    # Every node at once rather than one after the other (Fas 16 punkt 1): a
    # read is ~0.3 s per node and a node that does not answer costs its whole
    # connect timeout, so in series a cluster's read grew with every node and
    # every silent one added five seconds. `map` keeps the configured order, and each
    # node is judged afterwards exactly as before.
    #
    started = time.monotonic()
    lookups = _dns_servers_moved_beside(dns_names, resolve) if dns_names else None
    answers: list[NodeResponse] = []
    if nodes:
        with ThreadPoolExecutor(max_workers=len(nodes)) as pool:
            answers = list(pool.map(read_node, nodes))
    for node, answer in zip(nodes, answers, strict=True):
        entry, warning = _node_result(node, answer, target)
        results.append(entry)
        if warning is not None:
            warnings.append(warning)

    if vip is not None:
        _owner_without_keepalived(results, vip)
    vip_state, owners, unknown = _vip_state(results)
    valid = sum(1 for entry in results if entry["status_ok"])
    #
    # The release has rules, or a dns listener, and the node's engine is not
    # running them: every WAF object there in block mode gets its `on_engine_error`, and
    # while that node holds the VIP nothing answers on the dns listener. The
    # rule is `cluster_status.node_findings`, the one the pages read (B455).
    #
    published = {
        key: value
        for key, value in (
            ("waf_published", waf_published),
            ("vpatch_published", vpatch_published),
            ("dns_published", dns_published),
        )
        if value is not None
    }
    #
    # All the WAF engines, then virtual patching's, then all the dnsdists: a
    # reader that takes the first warning sees the same one every time.
    #
    found = [(entry, finding) for entry in results for finding in node_findings(entry, published)]
    for code in ENGINE_WARNING:
        for entry, finding in found:
            if finding.code == code:
                warnings.append(
                    Message(
                        code=finding.code,
                        message=ENGINE_WARNING[code].format(node=entry["name"]),
                        node=str(entry["name"]),
                    )
                )

    if lookups is not None:
        thread, moved = lookups
        thread.join(max(0.0, DNS_LOOKUP_BUDGET_SECONDS - (time.monotonic() - started)))
        warnings.extend(list(moved))

    result = {
        "nodes": results,
        "summary": {
            "configured_nodes": len(results),
            "reachable_nodes": sum(1 for entry in results if entry["reachable"]),
            "valid_status_nodes": valid,
            "vip_owner_count": len(owners),
            "vip_owners": owners,
            "vip_unknown_nodes": unknown,
            "vip_state": str(vip_state),
            #
            # The published release the nodes are measured against, carried in
            # the result so a reader can see what "current" was decided from
            # rather than having to ask a second command what is published.
            #
            "target": None if target is None else {"version": target.version, "hash": target.hash},
            "release_state": _release_state(results, target),
            **published,
        },
        #
        # Per object rather than per cluster, and empty when the comparison
        # could not be made at all. A row that finds no entry here reports
        # unknown, which is what every release published before manifests
        # existed produces.
        #
        "objects": {} if publish_path is None else _object_states(publish_path, results),
        "documents": {} if config_path is None else _document_states(config_path, target, results),
        "out_of_service": None if config_path is None else _out_of_service(config_path, results),
    }

    return StatusReport(
        result=result,
        warnings=tuple(warnings),
        valid_nodes=valid,
        configured_nodes=len(results),
    )
