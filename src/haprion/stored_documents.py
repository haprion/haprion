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
program that imports nothing else (`ASSESSMENT`). In the update and the
installer the release asked is the one that counts, so it counts what it reads
itself; in the rollback the release the package installed counts, the newest on
disk. The target is asked about what its own processes read, and only that: a
sort is asked on a way only where the way's target has a process that reads it
(`READ_BY`), and a target that has no module of its own for a sort does not read
it, which is said and does not stop the change. Only the rollback asks a release
other than the one that counts, so only there can a target lack a sort's module.

What the target refuses stops the change only where the target could not open
the document itself: an object, a draft, a network description, the settings, a
reservations file, one of the command line's files. What it will refuse only
when that document is published (a saved change that `load_written` or the
address rules of a write refuse) is named, and the change goes on. What the
running release refuses too is named and does not hold the way back: a way out
of an incident is not closed for a document that is already unreadable. That is
decided file by file for the sorts that are many files in one directory, so a
file only the target refuses stops the change beside one both refuse. What
could not be asked is said as that and never as a refusal of the document.

The interface's processes (the rollback and the update) read the documents as
the web account does, and are asked as that account (`--ask-as`). The
installer runs as root, as the command line's helpers do, and the target reads
the command line's files itself, by path: nothing secret crosses a process. Of
the BMC accounts it is asked those of the BMCs in the certificate registry, the
only ones the command line opens; another file in the directory is named as
skipped, for nothing reads it.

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
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple, cast

from haprion import (
    admin_file,
    blocklist_store,
    bmc_targets,
    cluster_settings,
    file_state,
    path_lists,
)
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

OK, REFUSED, UNASKED, SKIPPED, ABSENT = "ok", "refused", "unasked", "skipped", "absent"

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
# `bmc_state`, `bmc_account` (sealed, opened with the installation's keys in the
# target's process, which says only what it refuses) and `path_lists_copy` (the
# copy of the lists a version carries). A saved change is asked under the sort the
# target reads it with, `written` and `network_saved` where a publish reads it
# otherwise than an editor does; `Item.publish_only` says that a refusal of it
# holds nothing back.
#
# One program, run with `-I` in the target's interpreter. A release that has no
# module of its own for a sort (`ENTRY`) does not read the sort: `absent`. One
# that has the module and lacks the reader answers `unasked` for that kind,
# naming it.
#
ASSESSMENT = """\
import base64
import importlib
import inspect
import json
import sys
from contextlib import nullcontext
from pathlib import Path

FAULTS = (ImportError, AttributeError, TypeError, NameError, OSError)
SHOWN = 5


class Unreadable(OSError):
    # What the target could not open: said, and not a refusal. `read` is how many files of the
    # sort it did read, which the count says.
    def __init__(self, why, read=0):
        super().__init__(why)
        self.read = read


class Refused(ValueError):
    # What the target refuses of the files of a sort, each file by its name.
    def __init__(self, files):
        super().__init__(_said([f"{name}: {why}" for name, why in files.items()]))
        self.files = files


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


def _said(found):
    shown = found[:SHOWN]
    if len(found) > SHOWN:
        shown.append(f"and {len(found) - SHOWN} more")
    return "; ".join(shown)


def _each(names, read):
    # What the target's own reader says of each file, named, every file of them;
    # a fault stays a fault. A refusal says more than a file it could not open.
    refused, unopened, counted = {}, [], 0
    for name in names:
        try:
            read(name)
        except OSError as exc:
            unopened.append(f"{name}: {' '.join(str(exc).split()) or type(exc).__name__}")
        except FAULTS:
            raise
        except Exception as exc:
            refused[name] = " ".join(str(exc).split()) or type(exc).__name__
        else:
            counted += 1
    if refused:
        raise Refused(refused)
    if unopened:
        raise Unreadable(_said(unopened), counted)
    return counted


def _stored(module, item):
    # The files of a store as the target's own reader of one file reads each of them; a target
    # that has no such reader reads them all at once, and says no more than its first refusal.
    directory = Path(item["path"])
    one = getattr(module, "_read_one", None)
    if one is None:
        return len(module.read_all(directory=directory))
    names = sorted(
        p.name for p in directory.iterdir() if p.suffix == module.SUFFIX and not p.name.startswith(".")
    )
    return _each(names, lambda name: one(directory / name))


def _path_list():
    from haprion import path_lists

    return lambda item, document: _stored(path_lists, item)


def _saved_path_list():
    from haprion.path_lists import path_list

    # An older reader has no match argument. A valid prefix can also be a
    # fragment, so validating just the entries would silently change its meaning.
    takes_match = "match" in inspect.signature(path_list).parameters

    def read(item, document):
        fields = json.loads(document)
        if not takes_match:
            match = fields.pop("match", "prefix")
            if match != "prefix":
                raise ValueError(f"cannot represent match: {match}")
        path_list(item["name"], **fields)

    return read


def _path_lists_copy():
    from haprion.path_lists import load_snapshot

    def read(item, document):
        load_snapshot(document)
        return 1

    return read


def _blocklist():
    from haprion import blocklist_store

    return lambda item, document: _stored(blocklist_store, item)


def _blocklist_state():
    from haprion import blocklist_store

    def read(item, document):
        blocklist_store.read_state(directory=Path(item["path"]))
        return 1

    return read


def _dns_profile():
    from haprion import dns_profiles

    def read(item, document):
        policy = loaded.acme.dns_profiles
        directory = Path(policy.directory)
        names = sorted(p.name[1:-len(".profile.json")] for p in directory.glob(".*.profile.json"))
        return _each(
            names, lambda name: dns_profiles.read_materialized(policy, name, require_secure=False)
        )

    return read


def _ndes_profile():
    from haprion import ndes_profiles

    def read(item, document):
        policy = loaded.ndes
        directory = Path(policy.profiles.directory)
        names = sorted(p.stem for p in directory.glob("*.json") if not p.name.startswith("."))
        return _each(names, lambda name: ndes_profiles.resolve(policy, name, require_secure=False))

    return read


def _bmc_state():
    from haprion import bmc_targets

    def read(item, document):
        bmc_targets.read_state(Path(item["path"]))
        return 1

    return read


def _bmc_account():
    from haprion import bmc_targets
    from haprion.dns_profile_keys import KeyFileError, open_sealed, read_private_key

    def read(item, document):
        directory = Path(item["path"])
        profiles = getattr(getattr(loaded, "acme", None), "dns_profiles", None)
        if profiles is None or not profiles.private_keys:
            raise Unreadable("the runtime policy names no key that opens an account")
        try:
            keys = [read_private_key(Path(p), require_secure=False) for p in profiles.private_keys]
        except KeyFileError as exc:
            raise Unreadable(f"a key that opens the accounts cannot be read: {exc}") from exc

        def one(name):
            # Opened here and in no other process; nothing of the box is kept or said.
            # What the target could not open is told from what it refuses by the error's code
            # and by trying the key, never by the words of a message.
            try:
                key_id, box = bmc_targets.read_account(name, directory=directory, require_secure=False)
            except FAULTS:
                raise
            except bmc_targets.TargetError as exc:
                if exc.code == "account_unreadable":
                    raise ValueError(str(exc)) from None
                raise Unreadable(str(exc)) from None
            except Exception as exc:
                raise ValueError(type(exc).__name__) from None
            key = next((each for each in keys if each.key_id == key_id), None)
            if key is None:
                raise Unreadable("the key the account was sealed with is not this installation's")
            try:
                open_sealed(key, box)
            except (KeyFileError, ValueError, UnicodeError):
                raise Unreadable("the sealed account could not be opened") from None
            try:
                bmc_targets.open_account(keys, key_id, box, receiver_id=name)
            except FAULTS:
                raise
            except bmc_targets.TargetError as exc:
                raise ValueError(str(exc)) from None
            except Exception as exc:
                raise ValueError(type(exc).__name__) from None

        # The names are the counter's, from the registry: the accounts the command line opens.
        return _each(json.loads(document), one)

    return read


BUILDERS = {
    "proxy": _proxy,
    "written": _written,
    "network": lambda: _network(False),
    "network_saved": lambda: _network(True),
    "settings": _settings,
    "reservations": _reservations,
    "path_list": _path_list,
    "saved_path_list": _saved_path_list,
    "path_lists_copy": _path_lists_copy,
    "blocklist": _blocklist,
    "blocklist_state": _blocklist_state,
    "dns_profile": _dns_profile,
    "ndes_profile": _ndes_profile,
    "bmc_state": _bmc_state,
    "bmc_account": _bmc_account,
}
FILES = {"path_list", "blocklist", "blocklist_state", "dns_profile", "ndes_profile", "bmc_state", "bmc_account"}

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
            importlib.import_module(item["module"])
            readers[kind] = BUILDERS[kind]()
        except ModuleNotFoundError as exc:
            # Only the sort's own module missing is a release that does not read the sort.
            readers[kind] = (
                ("absent", item["module"])
                if exc.name == item["module"]
                else f"{type(exc).__name__}: {exc}"
            )
        except Exception as exc:
            readers[kind] = f"{type(exc).__name__}: {exc}"
    reader = readers[kind]
    if isinstance(reader, tuple):
        results.append(list(reader))
        continue
    if isinstance(reader, str):
        results.append(["unasked", reader])
        continue
    try:
        counted = reader(item, base64.b64decode(item["document"]))
    except OSError as exc:
        if kind in FILES:
            said = " ".join(str(exc).split()) or type(exc).__name__
            read = exc.read if isinstance(exc, Unreadable) else 0
            results.append(["skipped", said, {"read": read}])
        else:
            results.append(["unasked", f"{type(exc).__name__}: {exc}"])
    except FAULTS as exc:
        results.append(["unasked", f"{type(exc).__name__}: {exc}"])
    except Exception as exc:
        said = " ".join(str(exc).split()) or type(exc).__name__
        if isinstance(exc, Refused):
            results.append(["refused", said, {"files": exc.files}])
        else:
            results.append(["refused", said])
    else:
        results.append(["ok", str(counted) if isinstance(counted, int) else ""])
print(json.dumps({"policy": None, "results": results}))
"""

# Run in the target: `-I`, then its library directory first when it has one apart from its interpreter.
WRAPPER = "import sys;sys.path[:0]=[p for p in sys.argv[1:2] if p];exec(sys.argv[2])"

#
# What is asked of what the database holds, and by whom. The draft and change columns are those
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


# The update runs even on 0115. PostgreSQL resolves a table in a CASE
# branch before testing its condition, so defer parsing the fixed SELECT
# until the table exists (0125). Extract one JSON document per row, with the
# optional match column (0137) out of the column references. Missing match
# means prefix to both readers. The document goes through XML as base64:
# query_to_xml escapes `<`, `&` and `"`, but XML 1.0 has no place for
# U+FFFE and U+FFFF, which a fragment or a description may hold, and xmltable
# fails on them. Base64 is plain ASCII, so what comes out is what went in.
PATH_LISTS_QUERY = """
case when to_regclass('public.path_list') is null then '{}'::jsonb
else (select case when count(*) = 0 then '{}'::jsonb else jsonb_build_object('path_lists', jsonb_agg(
    jsonb_build_object('name', entry_name,
        'document', convert_from(decode(payload, 'base64'), 'UTF8')) order by entry_name
)) end
from xmltable('/table/row' passing query_to_xml(
    $$select name, encode(convert_to(jsonb_build_object(
        'paths', p.paths, 'description', p.description, 'revision', p.revision,
        'match', coalesce(to_jsonb(p)->>'match', 'prefix'))::text, 'UTF8'), 'base64') as payload
      from public.path_list p$$, false, false, '')
    columns entry_name text path 'name', payload text path 'payload'))
end
""".strip()


def rows_query(*, saved_only: bool) -> str:
    """The one query for the rows; `saved_only` omits drafts and path lists, read only by the interface."""

    saved = " and stage = 'saved'" if saved_only else ""
    lists = "" if saved_only else " || " + PATH_LISTS_QUERY
    return (
        "select jsonb_build_object("
        f"'drafts', coalesce((select {DRAFTS_QUERY.format(saved=saved)}), '[]'), "
        f"'changes', coalesce((select {CHANGES_QUERY}), '[]')){lists}"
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
    ("haprion.blocklist_store", "read_state"): "blocklist_state",
    ("haprion.dns_profiles", "read_materialized"): "dns_profile",
    ("haprion.ndes_profiles", "resolve"): "ndes_profile",
    ("haprion.bmc_targets", "read_state"): "bmc_state",
    ("haprion.bmc_targets", "open_account"): "bmc_account",
}

#
# The sorts the target is asked, each with its entry: the (module, function) of
# the target's own reader that the program calls. A target that has no such
# module does not read the sort. `READ_BY` says which process reads each sort,
# the interface's (`ui`, `ui/src`) or the command line's (`cli`,
# `src/haprion/cli`): the readers of the sort, `ASKED` and the entry, are
# reached by a call from a function of that process. A test derives the table
# from the calls between the modules (`tests/call_graph.py`) and holds it to
# this copy, with the sorts of `EVER_UI` added to the interface's; what the
# modules import does not say it, for the interface imports `haprion.reservations`
# for its constants and runs `changes_publish` in its own process.
#
ENTRY: dict[str, tuple[str, str]] = {
    "proxy": ("haprion.proxy_model", "load_proxy"),
    "written": ("haprion.proxy_model", "load_written"),
    "network": ("haprion.managed_network", "load_document"),
    "network_saved": ("haprion.managed_network", "load_document"),
    "settings": ("haprion.cluster_settings", "load_document"),
    "reservations": ("haprion.reservations", "load_reservations"),
    "path_list": ("haprion.path_lists", "read_all"),
    "saved_path_list": ("haprion.path_lists", "path_list"),
    "path_lists_copy": ("haprion.path_lists", "load_snapshot"),
    "blocklist": ("haprion.blocklist_store", "read_all"),
    "blocklist_state": ("haprion.blocklist_store", "read_state"),
    "dns_profile": ("haprion.dns_profiles", "read_materialized"),
    "ndes_profile": ("haprion.ndes_profiles", "resolve"),
    "bmc_state": ("haprion.bmc_targets", "read_state"),
    "bmc_account": ("haprion.bmc_targets", "open_account"),
}
UI, CLI = "ui", "cli"
_BOTH = frozenset({UI, CLI})
_CLI = frozenset({CLI})
#
# What a released interface has read, from `v1.0.0` to `v1.3.7` (`git grep` of `ui/src` in each
# tag): objects (`load_proxy`, and `load_written` from `v1.1.0`), the network description
# (`load_document`) and the cluster settings (`load_mapping`, `load_document` from `v1.2.1`). Saved
# path lists have been read since migration 0125. No release has read the reservations, the copy
# of the lists or any of the command line's files.
# A sort named here stays the interface's in `READ_BY` after the code stops reading it: the
# interface that is the target of a rollback may be older than the release that counts, and it
# still reads what it read.
#
EVER_UI = frozenset({"saved_path_list", "proxy", "written", "network", "network_saved", "settings"})
READ_BY: dict[str, frozenset[str]] = {
    "proxy": _BOTH,
    "written": _BOTH,
    "network": _BOTH,
    "network_saved": _BOTH,
    "settings": _BOTH,
    "reservations": _CLI,
    "path_list": _CLI,
    "saved_path_list": frozenset({UI}),
    "path_lists_copy": _CLI,
    "blocklist": _CLI,
    "blocklist_state": _CLI,
    "dns_profile": _CLI,
    "ndes_profile": _CLI,
    "bmc_state": _CLI,
    "bmc_account": _CLI,
}
KINDS = frozenset(ENTRY)


def asked(kind: str, *, cli: bool) -> bool:
    """Whether a way asks a sort: its target has a process that reads it."""

    return (CLI if cli else UI) in READ_BY[kind]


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
    ("haprion.cluster_settings", "profiles_from_result"): (
        "a helper's reading of the settings, made again by the installed release's poller; "
        "the file it reports is asked as settings",
        "",
    ),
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
    ("haprion.vpatch_store", "read_state"): (
        "a field the reader does not know is passed over, and the next pass writes the file again",
        "",
    ),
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


class DatabaseUnasked(Unasked):
    """The database did not answer; `detail` is what it, or the way to it, said."""

    def __init__(self, why: str, detail: str) -> None:
        super().__init__(why)
        self.detail = detail


class Answer(NamedTuple):
    """What the target says of one item: its state, why, and what more it says of the files of a sort.

    `files` is, for a refusal, each file the target refuses and what it says of
    it; `read` is, for a sort it could not open all of, how many files it did read.
    """

    state: str
    why: str
    files: Mapping[str, str] | None = None
    read: int = 0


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
    publish_only: bool = False
    """Whether a refusal holds nothing back: the document is read, and refused at a write."""

    def request(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "name": self.name,
            "vip": self.vip,
            "path": self.path,
            "module": ENTRY[self.kind][0],
            "document": base64.b64encode(self.document).decode("ascii"),
        }


# The sorts that ask a saved change as a publish writes it, besides how an editor opens it.
PUBLISH_KINDS = frozenset({"written", "network_saved"})

# The trees' documents, as they are counted: (kind, one).
TREE_SORTS = (
    ("proxy", "object"),
    ("network", "network description"),
    ("settings", "cluster settings file"),
    ("reservations", "reservations file"),
)

# The command line's own files, as they are counted: (kind, one, many).
FILE_SORTS = (
    ("path_list", "path list", "path lists"),
    ("path_lists_copy", "copy of the path lists", "copies of the path lists"),
    ("blocklist", "blocklist", "blocklists"),
    ("blocklist_state", "blocklist state", "blocklist states"),
    ("dns_profile", "DNS profile", "DNS profiles"),
    ("ndes_profile", "NDES profile", "NDES profiles"),
    ("bmc_state", "BMC state file", "BMC state files"),
    ("bmc_account", "BMC account", "BMC accounts"),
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
    held = base.resolve() if file_state.is_file(base / "pyvenv.cfg") else interpreter.resolve()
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
) -> tuple[str | None, list[Answer]]:
    """What the release behind `python` says of the policy and of each item.

    Answers (why it refuses the policy or None, one `Answer` per item), and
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
        results = [
            Answer(
                str(state),
                str(why),
                {str(name): str(text) for name, text in extra["files"].items()}
                if extra.get("files")
                else None,
                int(extra.get("read", 0)),
            )
            for state, why, *more in answer["results"]
            for extra in [more[0] if more else {}]
        ]
        unasked = answer.get("unasked")
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Unasked(f"its answer could not be read: {type(exc).__name__}: {exc}") from exc
    if unasked is not None:
        raise Unasked(f"it could not read the runtime policy: {unasked}")
    if refused is None and len(results) != len(items):
        raise Unasked(f"it answered for {len(results)} of {len(items)} documents")
    return (None if refused is None else str(refused)), results


def tree_prefixes(*, cli: bool) -> tuple[str, ...]:
    """The places in a cluster's tree that hold a sort the way asks."""

    places = {
        "proxy": PROXY_PREFIX,
        "network": network_location(),
        "settings": cluster_settings.LOCATION,
        "reservations": RESERVATIONS_PATH,
        "path_lists_copy": path_lists.SNAPSHOT,
    }
    return tuple(place for kind, place in places.items() if asked(kind, cli=cli))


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
        elif path == path_lists.SNAPSHOT:
            items.append(
                Item("path_lists_copy", f"path lists of cluster {cluster_id}", "", vip, document)
            )
    return [item for item in items if asked(item.kind, cli=cli)]


def row_items(
    rows: Mapping[str, Sequence[Mapping[str, str]]],
    vips: Mapping[str, str],
    skipped: list[str],
    names: Names,
    *,
    cli: bool,
) -> tuple[list[Item], int, int]:
    """The database holds drafts, saved changes and the interface's path lists.

    Answers them, and how many are drafts and how many saved changes. A saved
    document is asked twice where a write is held to more than an open: as the
    editor opens it, which holds the change back, and as a publish writes it,
    which only says that it will be refused (`publish_only`). The command line
    never opens a saved change: it reads it at a publish, so there every row is
    only the second.
    """

    def item(sort: str, label: str, name: str, vip: str, document: bytes) -> list[Item]:
        # Each way asks a sort only where its target reads it, whichever the row.
        if not asked(sort, cli=cli):
            return []
        return [Item(sort, label, name, vip, document, publish_only=cli or sort in PUBLISH_KINDS)]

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
        # An open draft is the editor's: the command line reads a saved object only as a publish does.
        kinds = [] if cli else ["proxy"]
        if stage == "saved":
            saved += 1
            kinds.append("written")
        else:
            drafts += 1
        for kind in kinds:
            items.extend(item(kind, label, name, vips[cluster_id], document))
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
        # The interface opens a saved change as the editor does, and a saved network also as a
        # publish writes it. The saved settings are read the same way in both. The command line
        # reads a saved change only at a publish.
        sorts = [kind]
        if kind == "network":
            sorts = ["network_saved"] if cli else ["network", "network_saved"]
        for sort in sorts:
            items.extend(item(sort, label, "", vips[cluster_id], document))
    for row in rows.get("path_lists", []):
        name = row["name"]
        items.extend(
            item("saved_path_list", f"saved path list {name}", name, "", row["document"].encode())
        )
    return items, drafts, saved


ROW_KEYS = {
    "path_lists": ("name", "document"),
    "drafts": ("cluster", "name", "stage", "yaml"),
    "changes": ("cluster", "kind", "document"),
}


def database_rows(args: argparse.Namespace) -> dict[str, list[dict[str, str]]] | None:
    """The drafts and saved changes the database holds, or None where there is no database to ask.

    Only the installer may go without one: a manager without the interface has
    no database, and what it says is that it did not ask. Whoever else is asked
    needs it. What the database does not answer is a `DatabaseUnasked`, which
    the installer reads as a database it did not ask (`rows_or_note`).
    """

    try:
        values = admin_file.read(Path(args.admin_file))
    except FileNotFoundError:
        if args.cli:
            return None
        raise Unasked(f"{args.admin_file} is not there") from None
    except (OSError, ValueError) as exc:
        raise DatabaseUnasked(one_line(str(exc)), one_line(str(exc))) from exc
    name, role = values.get("DB_NAME"), values.get("DB_ROLE")
    if not name or not role:
        why = f"DB_NAME or DB_ROLE is not set in {args.admin_file}"
        raise DatabaseUnasked(why, why)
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

    def unasked(detail: str) -> DatabaseUnasked:
        return DatabaseUnasked(f"{said}: {detail}" if detail else said, detail)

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
        raise unasked(f"no answer within {DATABASE_SECONDS} s") from None
    except (OSError, ValueError) as exc:
        raise unasked(f"{type(exc).__name__}: {one_line(str(exc))}") from exc
    if completed.returncode != 0:
        lines = [line for line in completed.stderr.splitlines() if line.strip()]
        raise unasked(
            one_line(lines[-1]) if lines else f"psql ended with code {completed.returncode}"
        )
    try:
        rows = json.loads(completed.stdout)
        if not isinstance(rows, dict):
            raise ValueError("not an object with drafts and changes")
        for section, keys in ROW_KEYS.items():
            found = rows.get(section, [])
            if not isinstance(found, list) or not all(
                isinstance(each, dict) and all(isinstance(each.get(key), str) for key in keys)
                for each in found
            ):
                raise ValueError(f"the {section} are not rows of {', '.join(keys)}")
    except ValueError as exc:
        raise DatabaseUnasked(
            f"the rows from the database could not be read: {exc}",
            f"the rows could not be read: {one_line(str(exc))}",
        ) from exc
    return cast("dict[str, list[dict[str, str]]]", rows)


def rows_or_note(
    args: argparse.Namespace,
) -> tuple[dict[str, list[dict[str, str]]] | None, str, str]:
    """The rows, or why there are none: (rows, the note that the database has none, the note that it did not answer).

    The installer goes on without a database that does not answer: the command
    line reads a saved change only at a publish, which needs the database, and an
    installation must not wait for something it does not itself use. The
    interface's ways need it, and a database that does not answer stops them.
    """

    try:
        rows = database_rows(args)
    except DatabaseUnasked as exc:
        if not args.cli:
            raise
        return None, "", f"not asked: saved changes (asking the database failed: {exc.detail})"
    except Exception as exc:
        if not args.cli:
            raise
        # Whatever else goes wrong in asking the database is no reason to stop an installation.
        detail = f"{type(exc).__name__}: {one_line(str(exc))}"
        return None, "", f"not asked: saved changes (asking the database failed: {detail})"
    if rows is None:
        return (
            None,
            "not asked: drafts and saved changes (no interface database on this manager)",
            "",
        )
    return rows, "", ""


def cli_items(
    args: argparse.Namespace, policy: object, registered: Collection[str], skipped: list[str]
) -> list[Item]:
    """The command line's own files that hold something: a directory that is not there holds none.

    A directory that cannot be read is named as skipped, and never taken for an empty one.
    `registered` are the BMCs of the certificate registry: the command line opens
    the account of each of them, and of no other file.
    """

    found: list[Item] = []

    def place(
        kind: str, what: str, directory: Path, *, file: str = "", document: bytes = b""
    ) -> None:
        # A state sort is a file, the one the command line writes, and a directory that holds
        # only what sits beside it (a lock, the lists a blocklist keeps) holds no state.
        if not asked(kind, cli=True):
            return
        try:
            held = file_state.is_file(directory / file) if file else holds(directory)
        except OSError as exc:
            skipped.append(f"skipped {what} in {directory}: {exc.strerror or type(exc).__name__}")
            return
        if held:
            found.append(Item(kind, f"{what} in {directory}", "", "", document, str(directory)))

    def accounts(directory: Path) -> None:
        if not asked("bmc_account", cli=True):
            return
        try:
            files = (
                sorted(each for each in directory.iterdir() if each.suffix == ".json")
                if file_state.is_dir(directory)
                else []
            )
        except OSError as exc:
            skipped.append(
                f"skipped the BMC accounts in {directory}: {exc.strerror or type(exc).__name__}"
            )
            return
        names = [each.stem for each in files if each.stem in registered]
        skipped.extend(
            f"skipped {each.name} in {directory}: no BMC in the registry names it; nothing reads it"
            for each in files
            if each.stem not in registered
        )
        if names:
            place("bmc_account", "the BMC accounts", directory, document=json.dumps(names).encode())

    place("path_list", "path lists", Path(args.path_lists))
    place("blocklist", "blocklists", Path(args.blocklists))
    place(
        "blocklist_state",
        "the blocklist state",
        Path(args.blocklist_state),
        file=blocklist_store.STATE_FILE,
    )
    place("bmc_state", "the BMC state", Path(args.bmc_state), file=bmc_targets.STATE_FILE)
    accounts(Path(args.bmc_accounts))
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

    return file_state.is_dir(directory) and any(directory.iterdir())


def limited(lines: Sequence[str], rest: str) -> list[str]:
    said = list(lines[:SHOWN])
    if len(lines) > SHOWN:
        said.append(f"and {len(lines) - SHOWN} more {rest}".rstrip())
    return said


def counts_line(
    items: Sequence[Item],
    results: Sequence[Answer],
    clusters: int,
    rows: tuple[int | None, int] | None,
    *,
    trees: int,
    cli: bool,
) -> str:
    """What was read, by sort. A file's sort counts the files the target read, one for a sort that is one file.

    The trees' documents are the first `trees` items, those the way asks and the
    target read: a sort the target has no module for was not read. `rows` is
    (drafts or None where the drafts are not asked, saved changes) when the
    database was.
    """

    read = [
        plural(
            sum(
                item.kind == kind and answer.state != SKIPPED
                for item, answer in list(zip(items, results, strict=False))[:trees]
            ),
            one,
        )
        for kind, one in TREE_SORTS
        if asked(kind, cli=cli)
    ]
    line = f"read {', '.join(read[:-1])} and {read[-1]} in {plural(clusters, 'cluster')}"
    files = []
    for kind, one, many in FILE_SORTS:
        if not any(item.kind == kind for item in items):
            continue
        # The files read: all of them where the sort was read, the ones before the first that
        # could not be opened where it was not.
        total = sum(
            int(answer.why or 1) if answer.state == OK else answer.read
            for item, answer in zip(items, results, strict=False)
            if item.kind == kind and answer.state in (OK, SKIPPED)
        )
        files.append(plural(total, one, many))
    if files:
        line += "; " + ", ".join(files)
    if rows is not None:
        drafts, saved = rows
        line += "; " if drafts is None else f"; {plural(drafts, 'draft')} and "
        line += plural(saved, "saved change")
        lists = sum(item.kind == "saved_path_list" for item in items)
        if lists:
            line += "; " + plural(lists, "saved path list")
    return line


# One thing a refusal says: the item, the file of it that is refused (none for a document) and why.
Finding = tuple[Item, str, str]


def findings(item: Item, answer: Answer) -> list[Finding]:
    """What a refusal says, file by file where the target named them."""

    if answer.files:
        return [(item, name, why) for name, why in answer.files.items()]
    return [(item, "", answer.why)]


def also_refused(found: Finding, running: Answer) -> bool:
    """Whether the running release refuses what the target does: the same file, where files are named."""

    item, name, _ = found
    if running.state != REFUSED:
        return False
    return not name or (running.files is not None and name in running.files)


def said_of(found: Sequence[Finding]) -> list[tuple[Item, str]]:
    """The findings by item, in order, each item with the files it is refused for, at most `SHOWN`."""

    grouped: dict[Item, list[str]] = {}
    for item, name, why in found:
        grouped.setdefault(item, []).append(f"{name}: {why}" if name else why)
    said = []
    for item, texts in grouped.items():
        shown = texts[:SHOWN]
        if len(texts) > SHOWN:
            shown.append(f"and {len(texts) - SHOWN} more")
        said.append((item, "; ".join(shown)))
    return said


def check(args: argparse.Namespace) -> int:
    policy = Path(args.policy)
    secure = bool(args.secure)
    names = Names(
        counter=args.counter_name or "the release that counts",
        target=args.target_name or "the target release",
        running=args.running_name or "the running release",
    )
    if not file_state.is_file(policy) or not os.access(policy, os.R_OK):
        print(f"skipped  no readable {policy}: no cluster's objects and no saved change were asked")
        print("outcome: skipped")
        return 0

    def unasked(why: str) -> int:
        print(f"could not be asked: {why}")
        print("outcome: unasked")
        return 3

    cli = bool(args.cli)
    rows: dict[str, list[dict[str, str]]] | None = None
    database_noted = database_failed = ""
    if args.rows_from_database:
        try:
            rows, database_noted, database_failed = rows_or_note(args)
        except Unasked as exc:
            return unasked(str(exc))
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
    prefixes = tree_prefixes(cli=cli)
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
        items.extend(tree_items(cluster_id, cluster.vip, files, skipped, cli=cli))
    trees = len(items)
    counted: tuple[int | None, int] | None = None
    if rows is not None:
        more, found, saved = row_items(
            rows,
            {key: value.vip for key, value in runtime.clusters.items()},
            skipped,
            names,
            cli=cli,
        )
        items.extend(more)
        counted = (None if cli else found, saved)
    if cli:
        registry = runtime.registry
        items.extend(
            cli_items(args, path_policy, registry.bmcs if registry is not None else (), skipped)
        )

    def lines(results: Sequence[Answer], *more: str) -> list[str]:
        said = limited(
            [
                *skipped,
                *(
                    f"skipped {item.label}: {answer.why}"
                    for item, answer in paired(results)
                    if answer.state == SKIPPED
                ),
            ],
            "skipped",
        )
        said.append(counts_line(items, results, clusters, counted, trees=trees, cli=cli))
        if database_noted:
            said.append(database_noted)
        elif database_failed:
            said.extend(
                [database_failed, "not asked: drafts; the interface's update and rollback ask them"]
            )
        elif rows is None:
            said.append("not asked: drafts and saved changes")
        elif cli:
            said.append("not asked: drafts; the interface's update and rollback ask them")
        return [*said, *more]

    def paired(results: Sequence[Answer]) -> list[tuple[Item, Answer]]:
        return list(zip(items, results, strict=True))

    def finish(code: int, outcome: str, said: Sequence[str]) -> int:
        print("\n".join([*said, f"outcome: {outcome}"]))
        return code

    account = args.ask_as or ""
    try:
        why_policy, answered = ask(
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
    results = [Answer(*each) for each in answered]
    results = [
        answer._replace(
            state=SKIPPED, why=f"{names.target} has no {answer.why} and does not read it"
        )
        if answer.state == ABSENT
        else answer
        for answer in results
    ]
    if why_policy is not None:
        return finish(
            2,
            "policy",
            [f"refused the runtime policy {policy}: {names.target} says {why_policy}"],
        )
    unasked_lines = [
        f"{item.label}: {answer.why}" for item, answer in paired(results) if answer.state == UNASKED
    ]
    stopped = [
        found
        for item, answer in paired(results)
        if answer.state == REFUSED and not item.publish_only
        for found in findings(item, answer)
    ]
    stopped_labels = {item.label for item, _, _ in stopped}
    at_publish = [
        (item, answer.why)
        for item, answer in paired(results)
        if answer.state == REFUSED and item.publish_only and item.label not in stopped_labels
    ]
    both: list[Finding] = []
    comparison = ""
    if stopped and args.running_python:
        if identity(args.running_python, args.running_path) == identity(
            args.target_python, args.target_path
        ):
            # Asked of itself it says the same: what it refuses, both refuse.
            both, stopped = stopped, []
            comparison = f"{names.target} is the running release; nothing to compare"
        else:
            refused_items = list(dict.fromkeys(item for item, _, _ in stopped))
            try:
                running_policy, again = ask(
                    args.running_python,
                    args.running_path,
                    policy,
                    secure=secure,
                    items=refused_items,
                    account=account,
                )
            except Unasked as exc:
                running_policy, again = None, []
                comparison = f"not compared: {names.running} could not be asked: {exc}"
            if running_policy is not None:
                comparison = f"not compared: {names.running} refuses the runtime policy too: {running_policy}"
            elif again:
                running = dict(zip(refused_items, (Answer(*each) for each in again), strict=True))
                # What the running release refuses is decided file by file: a file only the target
                # refuses holds the change back, whatever else of its sort both refuse.
                both = [found for found in stopped if also_refused(found, running[found[0]])]
                stopped = [found for found in stopped if found not in both]
    extra = [
        *limited(
            [
                f"will be refused at publish until corrected: {item.label}: {why}"
                for item, why in at_publish
            ],
            "will be refused at publish",
        ),
        *limited(
            [
                f"refused by both, not held back: {item.label}: {text}"
                for item, text in said_of(both)
            ],
            "not held back",
        ),
        *([comparison] if comparison else []),
        *limited([f"refused {item.label}: {text}" for item, text in said_of(stopped)], "refused"),
    ]
    if unasked_lines:
        extra += [f"could not be asked: {line}" for line in limited(unasked_lines, "not asked")]
        return finish(3, "unasked", lines(results, *extra))
    said = lines(results, *extra)
    if stopped:
        return finish(1, "refused", said)
    anything = (
        skipped
        or both
        or at_publish
        or database_failed
        or any(answer.state == SKIPPED for answer in results)
    )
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
        help="also ask the drafts, saved changes and path lists the interface's database holds",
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
    one.add_argument("--bmc-accounts", default=str(bmc_targets.ACCOUNTS))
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
