"""Whether a release reads every document the installed one has stored.

A field a newer release added to a stored document (`waf.observe` in an
object, `acme_challenge` in the cluster settings) is refused by an older
release's model, and the cluster then cannot be published. Every way of making
another release active asks this before it moves anything: `haprion-rollback`,
`update-platform-release` and the CLI installer, all with the one command

    python -I -m haprion.stored_documents check --target-python P ...

The question is split in two, by who knows the answer. What is stored is best
counted by a release that understands everything the others wrote: the
*counter*. It is the release this command runs in, which each way names: the
one the package installed for the rollback, the candidate for the update and the
installer. It reads the runtime policy, the cluster file and the certificate
registry, the trees of every cluster and, where it is asked to, the database and
the command line's own files. Whether another release reads them is answered
only by that release's own readers, run in the *target*'s interpreter by a
program that imports nothing else (`ASSESSMENT`). The counter is the release
that wrote last, so it counts the most; the target is asked about what its own
processes read, and only that.

What the target refuses stops the change only where the target could not open
the document itself: an object, a draft, a network description, the settings, a
reservations file, one of the command line's files. What it will refuse only
when that document is published (a saved change that `load_written` or the
address rules of a write refuse) is named, and the change goes on. What the
running release refuses too is named and does not hold the way back: a way out
of an incident is not closed for a document that is already unreadable. What
could not be asked is said as that and never as a refusal of the document.

The interface's processes (the rollback and the update) read the documents as
the web account does, and are asked as that account (`--ask-as`). The
installer runs as root, as the command line's helpers do, and the target reads
the command line's files itself, by path: nothing secret crosses a process.

Exit codes: 0 everything asked was read (or skipped, named); 1 the target
refuses a document; 2 the target refuses the runtime policy; 3 the target
could not be asked. The last line on stdout is `outcome: ok|partly|skipped|
refused|policy|unasked`, and the callers act on that line together with the
code, never on a code alone: Python gives 1 for a crash too.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import pwd
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from haprion import admin_file, blocklist_store, bmc_targets, cluster_settings, path_lists
from haprion.config import ConfigError, load_policy, load_runtime_config
from haprion.git_command import GitError
from haprion.managed_network import location as network_location
from haprion.managed_publish import PROXY_PREFIX, proxy_documents
from haprion.repo_snapshot import PublishError, read_tree_files, resolve_head
from haprion.reservations import RESERVATIONS_PATH

#
# The target's answer is waited for this long, each time it is asked; the
# database's answer for this long.
#
ASK_SECONDS = 300
DATABASE_SECONDS = 60
# Lines of each kind said before "and N more".
SHOWN = 5
ADMIN_FILE = "/etc/haprion/ui-admin.conf"

OK, REFUSED, UNASKED, SKIPPED = "ok", "refused", "unasked", "skipped"

#
# What the target is asked, by kind: the reader that its own processes read the
# document with. `proxy` is a stored object and an open draft (the editor opens
# a draft with `load_proxy`), `written` a saved object as a publish holds it
# (`load_written`, falling back to `load_proxy` for a release without it),
# `network`, `settings` and `reservations` the trees' documents,
# `network_saved` the saved network as `changes_publish` reads it, inside the
# write rules (`address_ranges.writing()`) where the target has them.
#
# The command line's own files (`--cli`, the installer) are read by the target
# itself, by path: `path_list`, `blocklist`, `dns_profile`, `ndes_profile`,
# `bmc_state` and `path_lists_copy` (the copy of the lists a version carries).
#
# One program, run with `-I` in the target's interpreter. A release that lacks a
# reader for a kind that is stored answers `unasked` for that kind, naming it.
#
ASSESSMENT = """\
import base64
import json
import sys
from contextlib import nullcontext
from pathlib import Path

FAULTS = (ImportError, AttributeError, TypeError, NameError, OSError)


def _proxy():
    from haprion.proxy_model import load_proxy

    return lambda item, document: load_proxy(item["name"], document)


def _written():
    from haprion import proxy_model

    load = getattr(proxy_model, "load_written", proxy_model.load_proxy)
    return lambda item, document: load(item["name"], document)


def _network(saved):
    from haprion.managed_network import load_document
    from haprion.managed_network import location as network_location

    def read(item, document):
        context = nullcontext()
        if saved:
            try:
                from haprion.address_ranges import writing

                context = writing()
            except ImportError:
                pass
        with context:
            load_document(document, ownership_vip=item["vip"], location=network_location())

    return read


def _settings():
    from haprion.cluster_settings import load_document

    return lambda item, document: load_document(document)


def _reservations():
    from haprion.reservations import load_reservations

    return lambda item, document: load_reservations(document)


def _each(item, names, read):
    # What the target's own reader says of each file, named; a fault stays a fault.
    for name in names:
        try:
            read(name)
        except FAULTS:
            raise
        except Exception as exc:
            raise ValueError(f"{name}: {exc}") from exc
    return len(names)


def _path_list():
    from haprion import path_lists

    return lambda item, document: len(path_lists.read_all(directory=Path(item["path"])))


def _path_lists_copy():
    from haprion.path_lists import load_snapshot

    def read(item, document):
        load_snapshot(document)
        return 1

    return read


def _blocklist():
    from haprion import blocklist_store

    def read(item, document):
        found = blocklist_store.read_all(directory=Path(item["path"]))
        if item["state"]:
            blocklist_store.read_state(directory=Path(item["state"]))
        return len(found)

    return read


def _dns_profile():
    from haprion import dns_profiles

    def read(item, document):
        policy = loaded.acme.dns_profiles
        directory = Path(policy.directory)
        names = sorted(p.name[1:-len(".profile.json")] for p in directory.glob(".*.profile.json"))
        return _each(
            item, names, lambda name: dns_profiles.read_materialized(policy, name, require_secure=False)
        )

    return read


def _ndes_profile():
    from haprion import ndes_profiles

    def read(item, document):
        policy = loaded.ndes
        directory = Path(policy.profiles.directory)
        names = sorted(p.stem for p in directory.glob("*.json") if not p.name.startswith("."))
        return _each(
            item, names, lambda name: ndes_profiles.resolve(policy, name, require_secure=False)
        )

    return read


def _bmc_state():
    from haprion import bmc_targets

    return lambda item, document: len(bmc_targets.read_state(Path(item["path"])))


BUILDERS = {
    "proxy": _proxy,
    "written": _written,
    "network": lambda: _network(False),
    "network_saved": lambda: _network(True),
    "settings": _settings,
    "reservations": _reservations,
    "path_list": _path_list,
    "path_lists_copy": _path_lists_copy,
    "blocklist": _blocklist,
    "dns_profile": _dns_profile,
    "ndes_profile": _ndes_profile,
    "bmc_state": _bmc_state,
}
FILES = {"path_list", "blocklist", "dns_profile", "ndes_profile", "bmc_state"}

from haprion.config import load_policy

secure = sys.argv[4] == "secure"
loaded = None
try:
    loaded = load_policy(Path(sys.argv[3]), require_secure=secure)
except FAULTS as exc:
    why = " ".join(str(exc).split()) or type(exc).__name__
    print(json.dumps({"policy": None, "unasked": f"{type(exc).__name__}: {why}", "results": []}))
    raise SystemExit(0)
except Exception as exc:
    why = " ".join(str(exc).split()) or type(exc).__name__
    print(json.dumps({"policy": why, "results": []}))
    raise SystemExit(0)
readers = {}
results = []
for item in json.load(sys.stdin):
    kind = item["kind"]
    if kind not in readers:
        try:
            readers[kind] = BUILDERS[kind]()
        except Exception as exc:
            readers[kind] = f"{type(exc).__name__}: {exc}"
    reader = readers[kind]
    if isinstance(reader, str):
        results.append(["unasked", reader])
        continue
    try:
        counted = reader(item, base64.b64decode(item["document"]))
    except OSError as exc:
        if kind in FILES:
            results.append(["skipped", " ".join(str(exc).split()) or type(exc).__name__])
        else:
            results.append(["unasked", f"{type(exc).__name__}: {exc}"])
    except FAULTS as exc:
        results.append(["unasked", f"{type(exc).__name__}: {exc}"])
    except Exception as exc:
        results.append(["refused", " ".join(str(exc).split()) or type(exc).__name__])
    else:
        results.append(["ok", str(counted) if isinstance(counted, int) else ""])
print(json.dumps({"policy": None, "results": results}))
"""

# Run in the target: `-I`, then its library directory first when it has one apart from its interpreter.
WRAPPER = "import sys;sys.path[:0]=[p for p in sys.argv[1:2] if p];exec(sys.argv[2])"

#
# What is asked of what the database holds, and by whom. The columns are those
# of the schema's first revision (0115): the question is run before a candidate's
# migration, against the schema the installed release runs on, and a column added
# later would stop every update to the release that asks for it.
#
DRAFTS_QUERY = (
    "jsonb_agg(jsonb_build_object('cluster', cluster, 'name', object_id, 'stage', stage, "
    "'yaml', yaml) order by cluster, object_id, stage) from proxy_draft where not deleted{saved}"
)
CHANGES_QUERY = (
    "jsonb_agg(jsonb_build_object('cluster', cluster, 'kind', kind, 'document', document) "
    "order by cluster, kind) from cluster_change"
)


def rows_query(*, saved_only: bool) -> str:
    """The one query for the rows; `saved_only` leaves out the drafts, which only the interface reads."""

    saved = " and stage = 'saved'" if saved_only else ""
    return (
        "select jsonb_build_object("
        f"'drafts', coalesce((select {DRAFTS_QUERY.format(saved=saved)}), '[]'), "
        f"'changes', coalesce((select {CHANGES_QUERY}), '[]'))"
    )


#
# The readers of stored documents in `src/haprion`, by (module, function): the
# one an operator's data reaches first, which a test finds by looking for a
# strict check of the keys of a document (`_only_keys`, `set(document) !=`,
# "unknown field", `read_state`). Each is asked, under the kind it is asked
# as, or is named here with the reason. A new reader that is in neither fails
# `test_stored_documents`. A reason that an operator can meet is also said in
# the manual's *What it does not do*: its second part is the sentence that the
# manual contains.
#
ASKED: dict[tuple[str, str], str] = {
    ("haprion.proxy_model", "load_proxy"): "proxy",
    ("haprion.cluster_settings", "load_mapping"): "settings",
    ("haprion.config", "parse_network"): "network",
    ("haprion.config", "load_policy"): "policy",
    ("haprion.reservations", "load_reservations"): "reservations",
    ("haprion.path_lists", "read_all"): "path_list",
    ("haprion.path_lists", "listing"): "path_list",
    ("haprion.path_lists", "digest"): "path_list",
    ("haprion.path_lists", "read"): "path_list",
    ("haprion.path_lists", "store_reader"): "path_list",
    ("haprion.path_lists", "write"): "path_list",
    ("haprion.path_lists", "load_snapshot"): "path_lists_copy",
    ("haprion.blocklist_store", "read_all"): "blocklist",
    ("haprion.blocklist_store", "listing"): "blocklist",
    ("haprion.blocklist_store", "write"): "blocklist",
    ("haprion.blocklist_store", "read_state"): "blocklist",
    ("haprion.dns_profiles", "read_materialized"): "dns_profile",
    ("haprion.ndes_profiles", "resolve"): "ndes_profile",
    ("haprion.bmc_targets", "read_state"): "bmc_state",
}
KINDS = frozenset(ASKED.values()) | {"written", "network_saved"}

#
# What is read and is not asked, and why. The manual's phrase is the second
# part, empty where an operator has nothing to meet; where there is one, the
# manual's *What it does not do* says it.
#
_REQUEST = "a request or an answer, read once where it arrives; none of it is stored"
_SEALED = "a sealed box arrives with a request and is opened once; none is stored"
_CLUSTER_FILE = (
    "the cluster file and the certificate registry are read by the command line only; "
    "the installer asks them with the runtime policy, the interface never reads them"
)
NOT_ASKED: dict[tuple[str, str], tuple[str, str]] = {
    ("haprion.backup_archive", "validate"): (
        "a node's state archive is read by the release that restores it",
        "node state archives",
    ),
    ("haprion.blocklist_store", "open_secret"): (_SEALED, ""),
    ("haprion.bmc_targets", "open_account"): (_SEALED, ""),
    ("haprion.cert_import", "import_authority"): (
        "the operator's own files, read at the import",
        "",
    ),
    ("haprion.cert_import", "import_certificate"): (
        "the operator's own files, read at the import",
        "",
    ),
    ("haprion.cert_issue", "build_request"): (_REQUEST, ""),
    ("haprion.cert_registry", "set_targets"): ("writes the registry it has just read", ""),
    ("haprion.cert_registry", "write"): ("writes the registry it has just read", ""),
    ("haprion.cert_request", "make_request"): (_REQUEST, ""),
    ("haprion.cert_retarget", "retarget"): (_REQUEST, ""),
    ("haprion.cert_upload", "open_upload"): (_SEALED, ""),
    ("haprion.cli.apply_common", "answer_of"): (_REQUEST, ""),
    ("haprion.cli.cert_scep_helper", "main"): (_REQUEST, ""),
    ("haprion.cli.cert_target_helper", "read_change"): (_REQUEST, ""),
    ("haprion.cli.node_helper", "main"): (_REQUEST, ""),
    ("haprion.cli.node_restore_helper", "test_profile"): (_REQUEST, ""),
    ("haprion.cli.readings_helper", "main"): (_REQUEST, ""),
    ("haprion.config", "bmc_target"): (
        _CLUSTER_FILE,
        "the cluster file and the certificate registry",
    ),
    ("haprion.config", "cluster"): (_CLUSTER_FILE, "the cluster file and the certificate registry"),
    ("haprion.config", "load_registry"): (
        _CLUSTER_FILE,
        "the cluster file and the certificate registry",
    ),
    ("haprion.config", "load_runtime_config"): (
        _CLUSTER_FILE,
        "the cluster file and the certificate registry",
    ),
    ("haprion.debian_package", "control"): ("read when a package is built, not stored", ""),
    ("haprion.dns_profiles", "open_profile"): (_SEALED, ""),
    ("haprion.dns_provider_catalog", "load_full_catalog"): (
        "the provider catalog is part of the release, not stored",
        "",
    ),
    ("haprion.dns_provider_catalog", "provider_by_id"): (
        "the provider catalog is part of the release, not stored",
        "",
    ),
    ("haprion.helper_protocol", "read_clusterless_request"): (_REQUEST, ""),
    ("haprion.helper_protocol", "read_helper_request"): (_REQUEST, ""),
    ("haprion.helper_protocol", "read_scoped_request"): (_REQUEST, ""),
    ("haprion.ndes", "validate_certificate"): ("the certificate a CA has just issued", ""),
    ("haprion.ndes_profiles", "open_profile"): (_SEALED, ""),
    ("haprion.node_join", "open_join_key"): (_SEALED, ""),
    ("haprion.node_package", "write_package"): ("read when a package is built, not stored", ""),
    ("haprion.oidc", "check_client"): ("an identity provider's answer", ""),
    ("haprion.oidc", "exchange"): ("an identity provider's answer", ""),
    ("haprion.traffic_collector", "fetch_waf"): ("a node's answer, read once", ""),
    ("haprion.traffic_collector", "load_config"): (
        "written by the platform step that installs the collector, not by a release",
        "the traffic collector's configuration file",
    ),
    ("haprion.traffic_collector", "ssh_fetch"): ("a node's answer, read once", ""),
}

#
# Not found by looking for a strict check of keys, and still not asked: what the
# manual says them by, and why.
#
NOT_ASKED_MORE: dict[str, str] = {
    "the values a form sends": "the form's own values are not stored text; the cluster file reads its mapping",
    "the base a draft was started from": "read only to show the settings the form does not show, which a refusal leaves visible",
}


class Unasked(Exception):
    """A release could not be asked: it did not answer, or answered with a crash."""

    def __init__(self, why: str, trace: str = "") -> None:
        super().__init__(why)
        self.trace = trace


@dataclass(frozen=True)
class Names:
    """The three releases a text can be about, as the caller names them."""

    counter: str
    target: str
    running: str


@dataclass(frozen=True)
class Item:
    """One stored document, named for the line that says what became of it."""

    kind: str
    label: str
    name: str
    vip: str
    document: bytes
    path: str = ""
    state: str = ""

    @property
    def publish_only(self) -> bool:
        """Whether a refusal holds nothing back: the document is read, and refused at a write."""

        return self.kind in PUBLISH_KINDS

    def request(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "name": self.name,
            "vip": self.vip,
            "path": self.path,
            "state": self.state,
            "document": base64.b64encode(self.document).decode("ascii"),
        }


PUBLISH_KINDS = frozenset({"written", "network_saved"})

TREE_SORTS = ("proxy", "network", "settings", "reservations")

# The command line's own files, as they are counted: (kind, one, many).
FILE_SORTS = (
    ("path_list", "path list", "path lists"),
    ("path_lists_copy", "copy of the path lists", "copies of the path lists"),
    ("blocklist", "blocklist", "blocklists"),
    ("dns_profile", "DNS profile", "DNS profiles"),
    ("ndes_profile", "NDES profile", "NDES profiles"),
    ("bmc_state", "BMC state file", "BMC state files"),
)

PLURALS = {
    "object": "objects",
    "network description": "network descriptions",
    "cluster settings file": "cluster settings files",
    "reservations file": "reservations files",
}


def plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one}" if count == 1 else f"{count} {many or PLURALS.get(one, one + 's')}"


def one_line(text: str) -> str:
    return " ".join(text.split())


def identity(python: str, path: str) -> tuple[Path, Path | None]:
    """Which release an interpreter and a library directory are.

    A release's interpreter is a link to the system's, and two releases share
    it: the release is the virtual environment around it. Resolved, so that
    `current` and the release it points at are the same.
    """

    interpreter = Path(python)
    base = interpreter.parent.parent
    held = base.resolve() if (base / "pyvenv.cfg").is_file() else interpreter.resolve()
    return held, (Path(path).resolve() if path else None)


@dataclass(frozen=True)
class Who:
    """The identity a release is asked as; nothing set means the one that is running."""

    user: int | None = None
    group: int | None = None
    extra_groups: list[int] | None = None


def credentials(account: str) -> Who:
    """The identity a release is asked as: the account, its group and its groups.

    Nothing when the account is the one running, which needs no change; an
    account that is not there is a release that cannot be asked as it.
    """

    try:
        entry = pwd.getpwnam(account)
    except KeyError:
        raise Unasked(f"the account {account} does not exist") from None
    if entry.pw_uid == os.geteuid():
        return Who()
    return Who(entry.pw_uid, entry.pw_gid, os.getgrouplist(account, entry.pw_gid))


def ask(
    python: str,
    path: str,
    policy: Path,
    *,
    secure: bool,
    items: Sequence[Item],
    account: str = "",
) -> tuple[str | None, list[tuple[str, str]]]:
    """What the release behind `python` says of the policy and of each item.

    Answers (why it refuses the policy or None, one (state, why) per item), and
    raises `Unasked` when the release did not answer at all. `account` is whom
    the question is asked as; the program is the release's own, and runs as the
    process of that release would that reads the document.
    """

    command = [
        python,
        "-I",
        "-c",
        WRAPPER,
        path,
        ASSESSMENT,
        str(policy),
        "secure" if secure else "plain",
    ]
    who = credentials(account) if account else Who()
    try:
        completed = subprocess.run(  # noqa: S603 - the caller's interpreter, fixed program
            command,
            input=json.dumps([item.request() for item in items]),
            capture_output=True,
            text=True,
            timeout=ASK_SECONDS,
            check=False,
            cwd="/",
            user=who.user,
            group=who.group,
            extra_groups=who.extra_groups,
        )
    except subprocess.TimeoutExpired as exc:
        raise Unasked(
            f"it did not answer within {ASK_SECONDS} s, asked {plural(len(items), 'document')}"
        ) from exc
    except OSError as exc:
        raise Unasked(f"{type(exc).__name__}: {exc}") from exc
    if completed.returncode != 0:
        lines = [line for line in completed.stderr.splitlines() if line.strip()]
        raise Unasked(
            one_line(lines[-1]) if lines else f"it ended with code {completed.returncode}",
            "\n".join(lines[-5:]),
        )
    try:
        answer = json.loads(completed.stdout)
        refused = answer["policy"]
        results = [(str(state), str(why)) for state, why in answer["results"]]
        unasked = answer.get("unasked")
    except (ValueError, KeyError, TypeError) as exc:
        raise Unasked(f"its answer could not be read: {type(exc).__name__}: {exc}") from exc
    if unasked is not None:
        raise Unasked(f"it could not read the runtime policy: {unasked}")
    if refused is None and len(results) != len(items):
        raise Unasked(f"it answered for {len(results)} of {len(items)} documents")
    return (None if refused is None else str(refused)), results


def tree_items(
    cluster_id: str, vip: str, files: dict[str, bytes], skipped: list[str], *, cli: bool
) -> list[Item]:
    """The documents of one cluster's committed tree that a publish reads strictly."""

    items: list[Item] = []
    for path, document in sorted(files.items()):
        if path.startswith(PROXY_PREFIX):
            try:
                found = proxy_documents({path: document})
            except ValueError:
                skipped.append(f"skipped {path} in cluster {cluster_id}: not an object file")
                continue
            for name, text in found:
                items.append(Item("proxy", f"{name} in cluster {cluster_id}", name, vip, text))
        elif path == network_location():
            items.append(Item("network", f"network of cluster {cluster_id}", "", vip, document))
        elif path == cluster_settings.LOCATION:
            items.append(Item("settings", f"settings of cluster {cluster_id}", "", vip, document))
        elif path == RESERVATIONS_PATH:
            items.append(
                Item("reservations", f"reservations of cluster {cluster_id}", "", vip, document)
            )
        elif cli and path == path_lists.SNAPSHOT:
            items.append(
                Item("path_lists_copy", f"path lists of cluster {cluster_id}", "", vip, document)
            )
    return items


def row_items(
    rows: Mapping[str, Sequence[Mapping[str, str]]],
    vips: Mapping[str, str],
    skipped: list[str],
    names: Names,
) -> tuple[list[Item], int, int]:
    """The documents the database holds: drafts, saved objects, saved network and settings.

    Answers them, and how many are drafts and how many saved changes. A saved
    document is asked twice where a write is held to more than an open: as the
    editor opens it, which holds the change back, and as a publish writes it,
    which only says that it will be refused.
    """

    items: list[Item] = []
    drafts = saved = 0
    for row in rows.get("drafts", []):
        name, cluster_id, stage = row["name"], row["cluster"], row["stage"]
        if cluster_id not in vips:
            skipped.append(
                f"skipped {name} in cluster {cluster_id} ({stage}): the cluster is not in the policy"
            )
            continue
        label = f"{name} in cluster {cluster_id} ({stage})"
        document = row["yaml"].encode()
        items.append(Item("proxy", label, name, vips[cluster_id], document))
        if stage == "saved":
            saved += 1
            items.append(Item("written", label, name, vips[cluster_id], document))
        else:
            drafts += 1
    for row in rows.get("changes", []):
        cluster_id, kind = row["cluster"], row["kind"]
        if cluster_id not in vips:
            skipped.append(
                f"skipped the saved {kind} of cluster {cluster_id}: the cluster is not in the policy"
            )
            continue
        if kind not in ("network", "settings"):
            skipped.append(
                f"skipped the saved {kind} of cluster {cluster_id}: "
                f"{names.counter} does not know that kind of change"
            )
            continue
        saved += 1
        label = f"{kind} of cluster {cluster_id} (saved)"
        document = row["document"].encode()
        items.append(Item(kind, label, "", vips[cluster_id], document))
        if kind == "network":
            items.append(Item("network_saved", label, "", vips[cluster_id], document))
    return items, drafts, saved


def database_rows(args: argparse.Namespace) -> dict[str, list[dict[str, str]]] | None:
    """The drafts and saved changes the database holds, or None where there is no database to ask.

    Only the installer may go without one: a manager without the interface has
    no database, and what it says is that it did not ask. Whoever else is asked
    needs it.
    """

    try:
        values = admin_file.read(Path(args.admin_file))
    except FileNotFoundError:
        if args.cli:
            return None
        raise Unasked(f"{args.admin_file} is not there") from None
    except (OSError, admin_file.AdminFileError) as exc:
        raise Unasked(one_line(str(exc))) from exc
    name, role = values.get("DB_NAME"), values.get("DB_ROLE")
    if not name or not role:
        raise Unasked(f"DB_NAME or DB_ROLE is not set in {args.admin_file}")
    command = [
        "psql",
        "-U",
        role,
        "-d",
        name,
        "-qtAX",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        rows_query(saved_only=args.cli),
    ]
    said = "the database did not say its drafts and saved changes"
    try:
        completed = subprocess.run(  # noqa: S603 - psql on PATH, fixed query
            command,
            capture_output=True,
            text=True,
            timeout=DATABASE_SECONDS,
            check=False,
            cwd="/",
        )
    except subprocess.TimeoutExpired:
        raise Unasked(f"{said}: no answer within {DATABASE_SECONDS} s") from None
    except OSError as exc:
        raise Unasked(f"{said}: {type(exc).__name__}: {exc}") from exc
    if completed.returncode != 0:
        lines = [line for line in completed.stderr.splitlines() if line.strip()]
        raise Unasked(f"{said}: {one_line(lines[-1])}" if lines else said)
    try:
        rows = json.loads(completed.stdout)
        if not isinstance(rows, dict):
            raise ValueError("not an object with drafts and changes")
    except ValueError as exc:
        raise Unasked(f"the rows from the database could not be read: {exc}") from exc
    return rows


def cli_items(args: argparse.Namespace, policy: object, skipped: list[str]) -> list[Item]:
    """The command line's own files that hold something: a directory that is not there holds none.

    A directory that cannot be read is named as skipped, and never taken for an empty one.
    """

    found: list[Item] = []

    def place(kind: str, what: str, directory: Path, state: Path | None = None) -> None:
        try:
            held = holds(directory) or (state is not None and holds(state))
        except OSError as exc:
            skipped.append(f"skipped {what} in {directory}: {exc.strerror or type(exc).__name__}")
            return
        if held:
            found.append(
                Item(kind, f"{what} in {directory}", "", "", b"", str(directory), str(state or ""))
            )

    place("path_list", "path lists", Path(args.path_lists))
    place("blocklist", "blocklists", Path(args.blocklists), Path(args.blocklist_state))
    place("bmc_state", "the BMC state", Path(args.bmc_state))
    acme = getattr(policy, "acme", None)
    dns = getattr(acme, "dns_profiles", None)
    if dns is not None:
        place("dns_profile", "DNS profiles", Path(dns.directory))
    ndes = getattr(policy, "ndes", None)
    if ndes is not None:
        place("ndes_profile", "NDES profiles", Path(ndes.profiles.directory))
    return found


def holds(directory: Path) -> bool:
    """Whether a directory holds anything; an `OSError` if it cannot be read."""

    return directory.is_dir() and any(directory.iterdir())


def limited(lines: Sequence[str], rest: str) -> list[str]:
    said = list(lines[:SHOWN])
    if len(lines) > SHOWN:
        said.append(f"and {len(lines) - SHOWN} more {rest}".rstrip())
    return said


def counts_line(
    tree: Mapping[str, int],
    items: Sequence[Item],
    results: Sequence[tuple[str, str]],
    clusters: int,
    rows: tuple[int | None, int] | None,
) -> str:
    """What was read, by sort. A file's sort counts the documents the target found in it.

    `rows` is (drafts or None where the drafts are not asked, saved changes) when the database was.
    """

    line = (
        f"read {plural(tree['proxy'], 'object')}, "
        f"{plural(tree['network'], 'network description')}, "
        f"{plural(tree['settings'], 'cluster settings file')} and "
        f"{plural(tree['reservations'], 'reservations file')} in {plural(clusters, 'cluster')}"
    )
    files = []
    for kind, one, many in FILE_SORTS:
        if not any(item.kind == kind for item in items):
            continue
        total = sum(
            int(why or 1)
            for item, (state, why) in zip(items, results, strict=False)
            if item.kind == kind and state == OK
        )
        files.append(plural(total, one, many))
    if files:
        line += "; " + ", ".join(files)
    if rows is not None:
        drafts, saved = rows
        line += "; " if drafts is None else f"; {plural(drafts, 'draft')} and "
        line += plural(saved, "saved change")
    return line


def check(args: argparse.Namespace) -> int:
    policy = Path(args.policy)
    secure = bool(args.secure)
    names = Names(
        counter=args.counter_name or "the release that counts",
        target=args.target_name or "the target release",
        running=args.running_name or "the running release",
    )
    if not policy.is_file() or not os.access(policy, os.R_OK):
        print(f"skipped  no readable {policy}: no cluster's objects and no saved change were asked")
        print("outcome: skipped")
        return 0

    def unasked(why: str) -> int:
        print(f"could not be asked: {why}")
        print("outcome: unasked")
        return 3

    rows: dict[str, list[dict[str, str]]] | None = None
    database_noted = ""
    if args.rows_from_database:
        try:
            rows = database_rows(args)
        except Unasked as exc:
            return unasked(str(exc))
        if rows is None:
            database_noted = (
                "not asked: drafts and saved changes (no interface database on this manager)"
            )
    try:
        path_policy = load_policy(policy, require_secure=secure)
        runtime = load_runtime_config(path_policy, require_secure=secure)
    except (ConfigError, OSError, ValueError) as exc:
        # The release that counts reads these files; if it cannot, nothing here is the target's fault.
        return unasked(
            f"{names.counter} cannot read the runtime policy, the cluster file or the "
            f"certificate registry named by {policy}: {one_line(str(exc)) or type(exc).__name__}"
        )

    skipped: list[str] = []
    items: list[Item] = []
    clusters = 0
    prefixes: tuple[str, ...] = (
        PROXY_PREFIX,
        network_location(),
        cluster_settings.LOCATION,
        RESERVATIONS_PATH,
    )
    if args.cli:
        prefixes = (*prefixes, path_lists.SNAPSHOT)
    for cluster_id, cluster in sorted(runtime.clusters.items()):
        repo = Path(cluster.config_path)
        try:
            _, head = resolve_head(repo)
            files = read_tree_files(repo, head, prefixes)
        except (GitError, PublishError, OSError, ValueError) as exc:
            # A file name that is no text (`UnicodeDecodeError`) is the publish's to refuse as well.
            skipped.append(
                f"skipped cluster {cluster_id}: {one_line(str(exc)) or type(exc).__name__}"
            )
            continue
        clusters += 1
        items.extend(tree_items(cluster_id, cluster.vip, files, skipped, cli=bool(args.cli)))
    tree = {kind: sum(item.kind == kind for item in items) for kind in TREE_SORTS}
    counted: tuple[int | None, int] | None = None
    if rows is not None:
        more, found, saved = row_items(
            rows, {key: value.vip for key, value in runtime.clusters.items()}, skipped, names
        )
        items.extend(more)
        counted = (None if args.cli else found, saved)
    if args.cli:
        items.extend(cli_items(args, path_policy, skipped))

    def lines(results: Sequence[tuple[str, str]], *more: str) -> list[str]:
        said = limited(
            [
                *skipped,
                *(
                    f"skipped {item.label}: {why}"
                    for item, (state, why) in paired(results)
                    if state == SKIPPED
                ),
            ],
            "skipped",
        )
        said.append(counts_line(tree, items, results, clusters, counted))
        if database_noted:
            said.append(database_noted)
        elif rows is None:
            said.append("not asked: drafts and saved changes")
        elif args.cli:
            said.append("not asked: drafts; the interface's update and rollback ask them")
        return [*said, *more]

    def paired(results: Sequence[tuple[str, str]]) -> list[tuple[Item, tuple[str, str]]]:
        return list(zip(items, results, strict=True))

    def finish(code: int, outcome: str, said: Sequence[str]) -> int:
        print("\n".join([*said, f"outcome: {outcome}"]))
        return code

    account = args.ask_as or ""
    try:
        why_policy, results = ask(
            args.target_python,
            args.target_path,
            policy,
            secure=secure,
            items=items,
            account=account,
        )
    except Unasked as exc:
        if exc.trace:
            print(exc.trace, file=sys.stderr)
        return finish(3, "unasked", [f"could not be asked: {names.target}: {exc}"])
    if why_policy is not None:
        return finish(
            2,
            "policy",
            [f"refused the runtime policy {policy}: {names.target} says {why_policy}"],
        )
    unasked_lines = [
        f"{item.label}: {why}" for item, (state, why) in paired(results) if state == UNASKED
    ]
    stopped = [
        (item, why)
        for item, (state, why) in paired(results)
        if state == REFUSED and not item.publish_only
    ]
    stopped_labels = {item.label for item, _ in stopped}
    at_publish = [
        (item, why)
        for item, (state, why) in paired(results)
        if state == REFUSED and item.publish_only and item.label not in stopped_labels
    ]
    both: list[tuple[Item, str]] = []
    comparison = ""
    if stopped and args.running_python:
        if identity(args.running_python, args.running_path) == identity(
            args.target_python, args.target_path
        ):
            # Asked of itself it says the same: what it refuses, both refuse.
            both, stopped = stopped, []
            comparison = f"{names.target} is the running release; nothing to compare"
        else:
            try:
                running_policy, again = ask(
                    args.running_python,
                    args.running_path,
                    policy,
                    secure=secure,
                    items=[item for item, _ in stopped],
                    account=account,
                )
            except Unasked as exc:
                running_policy, again = None, []
                comparison = f"not compared: {names.running} could not be asked: {exc}"
            if running_policy is not None:
                comparison = f"not compared: {names.running} refuses the runtime policy too: {running_policy}"
            elif again:
                for pair, (state, _) in zip(stopped, again, strict=True):
                    if state == REFUSED:
                        both.append(pair)
                stopped = [pair for pair in stopped if pair not in both]
    extra = [
        *limited(
            [
                f"will be refused at publish until corrected: {item.label}: {why}"
                for item, why in at_publish
            ],
            "will be refused at publish",
        ),
        *limited(
            [f"refused by both, not held back: {item.label}: {why}" for item, why in both],
            "not held back",
        ),
        *([comparison] if comparison else []),
        *limited([f"refused {item.label}: {why}" for item, why in stopped], "refused"),
    ]
    if unasked_lines:
        extra += [f"could not be asked: {line}" for line in limited(unasked_lines, "not asked")]
        return finish(3, "unasked", lines(results, *extra))
    said = lines(results, *extra)
    if stopped:
        return finish(1, "refused", said)
    anything = skipped or both or at_publish or any(state == SKIPPED for state, _ in results)
    if anything:
        return finish(0, "partly" if items else "skipped", said)
    return finish(0, "ok", said)


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="haprion.stored_documents", description=__doc__)
    commands = top.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check", help="ask a release whether it reads the stored documents")
    one.add_argument("--target-python", required=True)
    one.add_argument("--target-path", default="")
    one.add_argument("--target-name", default="")
    one.add_argument("--running-python")
    one.add_argument("--running-path", default="")
    one.add_argument("--running-name", default="")
    one.add_argument("--counter-name", default="")
    one.add_argument("--policy", required=True)
    mode = one.add_mutually_exclusive_group(required=True)
    mode.add_argument("--secure", action="store_true")
    mode.add_argument("--plain", action="store_true")
    one.add_argument(
        "--rows-from-database",
        action="store_true",
        help="also ask the drafts and saved changes the interface's database holds",
    )
    one.add_argument("--admin-file", default=ADMIN_FILE)
    one.add_argument(
        "--ask-as", default="", help="the account the target is asked as (its own processes')"
    )
    one.add_argument(
        "--cli",
        action="store_true",
        help="the installer: also the command line's own files, and from the database only saved changes",
    )
    one.add_argument("--path-lists", default=str(path_lists.DIRECTORY))
    one.add_argument("--blocklists", default=str(blocklist_store.DEFINITIONS))
    one.add_argument("--blocklist-state", default=str(blocklist_store.STATE))
    one.add_argument("--bmc-state", default=str(bmc_targets.STATE_DIRECTORY))
    return top


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return check(args)
    except Exception as exc:  # noqa: BLE001 - whatever stops the counting is not a refused document
        print(
            f"could not be asked: counting the stored documents failed: {type(exc).__name__}: {one_line(str(exc))}"
        )
        print("outcome: unasked")
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
