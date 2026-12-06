"""Whether a release reads every document the installed one has stored.

A field a newer release added to a stored document (`waf.observe` in an
object, `acme_challenge` in the cluster settings) is refused by an older
release's model, and the cluster then cannot be published. Every way of making
another release active asks this before it moves anything: `haprion-rollback`,
`update-platform-release` and the CLI installer, all with the one command

    python -I -m haprion.stored_documents check --target-python P ...

The question is split in two, by who knows the answer. What is stored is best
counted by the release that is installed - the newest, which understands the
runtime policy, the cluster file and every tree it ever wrote - and that is
this process, the *counter*. Whether a release reads it is answered only by
that release's own model functions, run in the *target*'s interpreter by a
program that imports nothing else (`ASSESSMENT`). The target is asked only what
its own processes read: the runtime policy (`load_policy`), never the cluster
file or the certificate registry, which only the CLI reads.

What the target refuses and the running release refuses too is named and does
not hold the way back: a way out of an incident is not closed for a document
that is already unreadable. What could not be asked is said as that and never
as a refusal of the document.

Exit codes: 0 everything asked was read (or skipped, named); 1 the target
refuses a document; 2 the target refuses the runtime policy; 3 the target
could not be asked. The last line on stdout is `outcome: ok|partly|skipped|
refused|policy|unasked`.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from haprion import cluster_settings
from haprion.config import ConfigError, load_policy, load_runtime_config
from haprion.git_command import GitError
from haprion.managed_network import location as network_location
from haprion.managed_publish import PROXY_PREFIX, proxy_documents
from haprion.repo_snapshot import PublishError, read_tree_files, resolve_head

#
# The target's answer is waited for this long, each time it is asked.
#
ASK_SECONDS = 300
# Lines of each kind said before "and N more".
SHOWN = 5

OK, REFUSED, UNASKED = "ok", "refused", "unasked"

#
# What the target is asked, by kind: the reader that its own processes read the
# document with. `proxy` is a stored object and an open draft (the editor opens
# a draft with `load_proxy`), `written` a saved change (a write is held to
# `load_written`, falling back to `load_proxy` for a release without it),
# `network` and `settings` the trees' documents, `network_saved` the saved
# network as `changes_publish` reads it (inside `address_ranges.writing()`
# where the target has it) and `settings_saved` the saved settings.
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


BUILDERS = {
    "proxy": _proxy,
    "written": _written,
    "network": lambda: _network(False),
    "network_saved": lambda: _network(True),
    "settings": _settings,
    "settings_saved": _settings,
}

from haprion.config import load_policy

secure = sys.argv[4] == "secure"
try:
    load_policy(Path(sys.argv[3]), require_secure=secure)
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
        reader(item, base64.b64decode(item["document"]))
    except FAULTS as exc:
        results.append(["unasked", f"{type(exc).__name__}: {exc}"])
    except Exception as exc:
        results.append(["refused", " ".join(str(exc).split()) or type(exc).__name__])
    else:
        results.append(["ok", ""])
print(json.dumps({"policy": None, "results": results}))
"""

# Run in the target: `-I`, then its library directory first when it has one apart from its interpreter.
WRAPPER = "import sys;sys.path[:0]=[p for p in sys.argv[1:2] if p];exec(sys.argv[2])"


class Unasked(Exception):
    """A release could not be asked: it did not answer, or answered with a crash."""


@dataclass(frozen=True)
class Item:
    """One stored document, named for the line that says what became of it."""

    kind: str
    label: str
    name: str
    vip: str
    document: bytes

    def request(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "name": self.name,
            "vip": self.vip,
            "document": base64.b64encode(self.document).decode("ascii"),
        }


def plural(count: int, one: str, many: str | None = None) -> str:
    return f"{count} {one}" if count == 1 else f"{count} {many or one + 's'}"


def one_line(text: str) -> str:
    return " ".join(text.split())


def ask(
    python: str, path: str, policy: Path, *, secure: bool, items: Sequence[Item]
) -> tuple[str | None, list[tuple[str, str]]]:
    """What the release behind `python` says of the policy and of each item.

    Answers (why it refuses the policy or None, one (state, why) per item), and
    raises `Unasked` when the release did not answer at all.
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
    try:
        completed = subprocess.run(  # noqa: S603 - the caller's interpreter, fixed program
            command,
            input=json.dumps([item.request() for item in items]),
            capture_output=True,
            text=True,
            timeout=ASK_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise Unasked(f"it did not answer within {ASK_SECONDS} s") from exc
    except OSError as exc:
        raise Unasked(f"{type(exc).__name__}: {exc}") from exc
    if completed.returncode != 0:
        lines = [line for line in completed.stderr.splitlines() if line.strip()]
        print("\n".join(lines[-5:]), file=sys.stderr)
        raise Unasked(
            one_line(lines[-1]) if lines else f"it ended with code {completed.returncode}"
        )
    try:
        answer = json.loads(completed.stdout)
        refused = answer["policy"]
        results = [(str(state), str(why)) for state, why in answer["results"]]
    except (ValueError, KeyError, TypeError) as exc:
        raise Unasked(f"its answer could not be read: {type(exc).__name__}: {exc}") from exc
    if refused is None and len(results) != len(items):
        raise Unasked(f"it answered for {len(results)} of {len(items)} documents")
    return (None if refused is None else str(refused)), results


def tree_items(
    cluster_id: str, vip: str, files: dict[str, bytes], skipped: list[str]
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
    return items


def row_items(
    rows: dict[str, list[dict[str, str]]], vips: dict[str, str], skipped: list[str]
) -> tuple[list[Item], int, int]:
    """The documents the database holds: drafts, saved objects, saved network and settings.

    Answers them, and how many are drafts and how many saved changes.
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
        if stage == "saved":
            saved += 1
            items.append(Item("written", label, name, vips[cluster_id], document))
        else:
            drafts += 1
            items.append(Item("proxy", label, name, vips[cluster_id], document))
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
                "the running release does not know that kind of change"
            )
            continue
        saved += 1
        items.append(
            Item(
                f"{kind}_saved",
                f"{kind} of cluster {cluster_id} (saved)",
                "",
                vips[cluster_id],
                row["document"].encode(),
            )
        )
    return items, drafts, saved


def limited(lines: Sequence[str], rest: str) -> list[str]:
    said = list(lines[:SHOWN])
    if len(lines) > SHOWN:
        said.append(f"and {len(lines) - SHOWN} more {rest}".rstrip())
    return said


def check(args: argparse.Namespace) -> int:
    policy = Path(args.policy)
    secure = bool(args.secure)
    if not policy.is_file() or not os.access(policy, os.R_OK):
        print(f"skipped  no readable {policy}: no cluster's objects and no saved change were asked")
        print("outcome: skipped")
        return 0
    rows: dict[str, list[dict[str, str]]] = {}
    if args.rows_on_stdin:
        try:
            rows = json.load(sys.stdin)
            if not isinstance(rows, dict):
                raise ValueError("not an object with drafts and changes")
        except ValueError as exc:
            print(f"could not be asked: the rows from the database could not be read: {exc}")
            print("outcome: unasked")
            return 3
    try:
        runtime = load_runtime_config(
            load_policy(policy, require_secure=secure), require_secure=secure
        )
    except (ConfigError, OSError, ValueError) as exc:
        # The running release reads these files; if it cannot, nothing here is the target's fault.
        print(
            f"could not be asked: the running release cannot read the runtime policy, the cluster "
            f"file or the certificate registry named by {policy}: {one_line(str(exc)) or type(exc).__name__}"
        )
        print("outcome: unasked")
        return 3

    skipped: list[str] = []
    items: list[Item] = []
    clusters = 0
    for cluster_id, cluster in sorted(runtime.clusters.items()):
        repo = Path(cluster.config_path)
        try:
            _, head = resolve_head(repo)
            files = read_tree_files(
                repo, head, (PROXY_PREFIX, network_location(), cluster_settings.LOCATION)
            )
        except (GitError, PublishError, OSError) as exc:
            skipped.append(
                f"skipped cluster {cluster_id}: {one_line(str(exc)) or type(exc).__name__}"
            )
            continue
        clusters += 1
        items.extend(tree_items(cluster_id, cluster.vip, files, skipped))
    objects = sum(item.kind == "proxy" for item in items)
    networks = sum(item.kind == "network" for item in items)
    settings = sum(item.kind == "settings" for item in items)
    drafts = saved = 0
    if args.rows_on_stdin:
        more, drafts, saved = row_items(
            rows, {key: value.vip for key, value in runtime.clusters.items()}, skipped
        )
        items.extend(more)

    says: list[str] = limited(skipped, "skipped")
    if not args.rows_on_stdin:
        says.append(
            "not asked: drafts and saved changes; the interface's update and rollback ask them"
        )
    counts = (
        f"read {plural(objects, 'object')}, {plural(networks, 'network description')} and "
        f"{plural(settings, 'cluster settings file')} in {plural(clusters, 'cluster')}"
    )
    if args.rows_on_stdin:
        counts += f"; {plural(drafts, 'draft')} and {plural(saved, 'saved change')}"
    says.append(counts)

    def finish(code: int, outcome: str, *more: str) -> int:
        print("\n".join([*says, *more, f"outcome: {outcome}"]))
        return code

    try:
        why_policy, results = ask(
            args.target_python, args.target_path, policy, secure=secure, items=items
        )
    except Unasked as exc:
        says.clear()
        return finish(3, "unasked", f"could not be asked: the target release: {exc}")
    if why_policy is not None:
        says.clear()
        return finish(
            2,
            "policy",
            f"refused the runtime policy {policy}: the target release says {why_policy}",
        )
    unasked = [
        f"{item.label}: {why}"
        for item, (state, why) in zip(items, results, strict=True)
        if state == UNASKED
    ]
    if unasked:
        return finish(
            3,
            "unasked",
            *(f"could not be asked: {line}" for line in limited(unasked, "not asked")),
        )
    refused = [
        (item, why) for item, (state, why) in zip(items, results, strict=True) if state == REFUSED
    ]
    both: list[tuple[Item, str]] = []
    comparison = ""
    if (
        refused
        and args.running_python
        and (args.running_python, args.running_path)
        != (
            args.target_python,
            args.target_path,
        )
    ):
        try:
            running_policy, again = ask(
                args.running_python,
                args.running_path,
                policy,
                secure=secure,
                items=[item for item, _ in refused],
            )
        except Unasked as exc:
            running_policy, again = None, []
            comparison = f"not compared: the running release could not be asked: {exc}"
        if running_policy is not None:
            comparison = f"not compared: the running release refuses the runtime policy too: {running_policy}"
        elif again:
            for pair, (state, _) in zip(refused, again, strict=True):
                if state == REFUSED:
                    both.append(pair)
            refused = [pair for pair in refused if pair not in both]
    shown = limited(
        [f"refused by both, not held back: {item.label}: {why}" for item, why in both],
        "not held back",
    )
    refused_lines = limited([f"refused {item.label}: {why}" for item, why in refused], "refused")
    extra = [*shown, *([comparison] if comparison else []), *refused_lines]
    if refused:
        return finish(1, "refused", *extra)
    if skipped or both:
        return finish(0, "partly" if items else "skipped", *extra)
    return finish(0, "ok", *extra)


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="haprion.stored_documents", description=__doc__)
    commands = top.add_subparsers(dest="command", required=True)
    one = commands.add_parser("check", help="ask a release whether it reads the stored documents")
    one.add_argument("--target-python", required=True)
    one.add_argument("--target-path", default="")
    one.add_argument("--running-python")
    one.add_argument("--running-path", default="")
    one.add_argument("--policy", required=True)
    mode = one.add_mutually_exclusive_group(required=True)
    mode.add_argument("--secure", action="store_true")
    mode.add_argument("--plain", action="store_true")
    one.add_argument("--rows-on-stdin", action="store_true")
    return top


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    return check(args)


if __name__ == "__main__":
    raise SystemExit(main())
