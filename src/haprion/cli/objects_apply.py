"""``haprion-objects apply`` and ``remove`` - the objects from files (Fas 23, B293).

The terminal's way to what *Proxies* saves: each file is one object's document,
named by the file (`shop.yaml` is the object `shop`), in the same form the
interface stores. What is stored is read first, through the same helper the
listing uses, and only what differs is published - as one version, through
the helper the interface publishes saved changes with, against the head just
read. A second run with the same files changes nothing and says so, which is
what lets an Ansible role run again without effect.

An object no file names is left alone unless `--prune` asks for it to go;
`remove` takes names, and a name that is not stored is already removed.
`--check` says what would change and changes nothing. A publish is not a
deploy: `haprion-deploy -c <cluster>` takes it to the nodes.

    haprion-objects apply -c <cluster> <file|dir>... [--prune] [--check] [-m <comment>]
                          [--allow-certificate-mismatch] [--json]
    haprion-objects remove -c <cluster> <name>... [--check] [-m <comment>] [--json]
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO

from haprion import (
    check_policy,
    crs,
    exit_codes,
    file_state,
    held_ports,
    labels,
    rule_order,
    safe_yaml,
    server_names,
    waf_scope,
)
from haprion.cli import arguments, changes_publish
from haprion.cli.apply_common import (
    PartlyDone,
    Refused,
    RunHelper,
    RunPublish,
    answer_of,
    diff,
    envelope,
    unreadable,
)
from haprion.cli.cluster_settings import run_publish_helper
from haprion.envelope import new_request_id
from haprion.helper_protocol import write_document
from haprion.proxy_model import (
    MAX_MODEL_BYTES,
    NAME,
    NAME_RULE,
    ModelError,
    load_proxy,
    load_written,
    name_refusal,
)
from haprion.version_history import MAX_COMMENT_BYTES, comment_problem

OPERATION = "objects_apply"
SUFFIXES = (".yaml", ".yml")


@dataclass(frozen=True, slots=True)
class Plan:
    added: tuple[str, ...]
    changed: tuple[str, ...]
    removed: tuple[str, ...]
    unchanged: tuple[str, ...]
    #
    # What each added or changed object would be published as, and a removal
    # as None: the request the helper is sent, in order.
    #
    documents: Mapping[str, str | None] = field(default_factory=dict)
    diffs: Mapping[str, str] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not (self.added or self.changed or self.removed)


def _parser(command: str) -> argparse.ArgumentParser:
    parser = arguments.ArgumentParser(prog=f"haprion-objects {command}", add_help=True)
    parser.add_argument("-c", "--cluster", required=True)
    parser.add_argument("targets", nargs="+", metavar="FILE|DIR" if command == "apply" else "NAME")
    parser.add_argument(
        "--check", action="store_true", help="say what would change; change nothing"
    )
    parser.add_argument("-m", "--comment", default="")
    parser.add_argument("--json", action="store_true")
    if command == "apply":
        parser.add_argument(
            "--prune", action="store_true", help="remove stored objects no file names"
        )
        parser.add_argument("--allow-certificate-mismatch", action="store_true")
    return parser


def read_files(targets: Sequence[str]) -> dict[str, str]:
    """Every object the files describe, by name, each checked on its own first.

    A directory contributes its `.yaml` and `.yml` files, not its
    subdirectories: what is applied is what somebody can see listed. Each
    document is read by the model the helper reads it with, so a mistake is
    named by its file before anything is asked of the manager.

    A directory named on purpose and holding none is a cluster without objects
    - what `haprion-export` writes for one - and gives nothing to apply (review
    26-10-24, 15-04). Files named that hold no object are still refused.
    """

    files: list[Path] = []
    for target in targets:
        path = Path(target)
        if file_state.is_dir(path):
            files.extend(
                sorted(
                    child
                    for child in path.iterdir()
                    if file_state.is_file(child) and child.suffix in SUFFIXES
                )
            )
        elif file_state.is_file(path):
            files.append(path)
        else:
            raise Refused("not_found", f"{target}: no such file or directory", exit_codes.NOT_FOUND)
    documents: dict[str, str] = {}
    origin: dict[str, Path] = {}
    for path in files:
        name = path.stem
        if not NAME.fullmatch(name):
            raise Refused(
                "invalid_name",
                f"{path}: {name} is not a usable object name - {name_refusal(name)}; use {NAME_RULE}",
            )
        if name in origin:
            raise Refused("duplicate", f"{path}: {name} is also {origin[name]}")
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise unreadable(path, exc) from exc
        if len(data) > MAX_MODEL_BYTES:
            raise Refused("too_long", f"{path}: larger than {MAX_MODEL_BYTES} bytes")
        #
        # Read as a stored object here, and held to the rules for what is
        # written only once the plan says it is written: an export of an
        # object stored before a rule changes nothing when applied, as the
        # plan says, and was refused whole (code review 2026-10-30 again,
        # R12).
        #
        try:
            text = data.decode("utf-8")
            load_proxy(name, data)
        except UnicodeDecodeError as exc:
            raise Refused("object_invalid", f"{path}: {safe_yaml.failure(exc)}") from exc
        except ModelError as exc:
            raise Refused("object_invalid", f"{path}: {exc}") from exc
        documents[name] = text
        origin[name] = path
    if not documents and not any(file_state.is_dir(Path(target)) for target in targets):
        raise Refused("nothing", "no object files found")
    return documents


def stored(result: Mapping[str, Any]) -> tuple[str | None, dict[str, str]]:
    """The head and each stored object's document, from an objects helper result."""

    entries = result.get("objects")
    if not isinstance(entries, list):
        raise Refused(
            "dependency_unavailable",
            "the objects helper returned no object list",
            exit_codes.UNAVAILABLE,
        )
    commit = result.get("commit")
    return (
        commit if isinstance(commit, str) else None,
        {
            str(entry["name"]): str(entry.get("document", ""))
            for entry in entries
            if isinstance(entry, Mapping) and isinstance(entry.get("name"), str)
        },
    )


def plan_apply(wanted: Mapping[str, str], current: Mapping[str, str], *, prune: bool) -> Plan:
    added = tuple(sorted(name for name in wanted if name not in current))
    changed = tuple(
        sorted(name for name in wanted if name in current and current[name] != wanted[name])
    )
    unchanged = tuple(
        sorted(name for name in wanted if name in current and current[name] == wanted[name])
    )
    removed = tuple(sorted(name for name in current if name not in wanted)) if prune else ()
    #
    # Every object's refusal is said, whatever refused it, not the first
    # object's alone; the message has a bound (`apply_common.MAX_MESSAGE`), so
    # the whole list is in the details too.
    #
    refusals: list[str] = []
    for name in (*added, *changed):
        try:
            load_written(name, wanted[name].encode())
        except ModelError as exc:
            refusals.append(f"{name}: {exc}")
            continue
        #
        # A new WAF exception on a part of the request its rule does not read
        # would change nothing (B605); one the object already had is read as
        # before.
        #
        if unread := waf_scope.unread_new_in(
            name, wanted[name], current.get(name), crs.installed_reads()
        ):
            refusals.append(f"{name}: {waf_scope.said_together(unread)}")
    if refusals:
        raise Refused(
            "object_invalid", waf_scope.said_together(refusals), details={"refusals": refusals}
        )
    #
    # Removed first, then changed, then added: when the plan is published in
    # more than one batch, a name, port or pool a removed or changed object
    # lets go is free before the batch whose new object takes it (code review
    # 2026-10-30 again, R11).
    #
    documents: dict[str, str | None] = dict.fromkeys(removed)
    documents.update({name: wanted[name] for name in (*changed, *added)})
    return Plan(
        added=added,
        changed=changed,
        removed=removed,
        unchanged=unchanged,
        documents=documents,
        diffs={name: diff(name, current[name], wanted[name]) for name in changed},
    )


def plan_remove(names: Sequence[str], current: Mapping[str, str]) -> Plan:
    for name in names:
        if not NAME.fullmatch(name):
            raise Refused(
                "invalid_name",
                f"{name} is not a usable object name - {name_refusal(name)}; use {NAME_RULE}",
            )
    removed = tuple(sorted({name for name in names if name in current}))
    return Plan(
        added=(),
        changed=(),
        removed=removed,
        unchanged=tuple(sorted({name for name in names if name not in current})),
        documents=dict.fromkeys(removed),
    )


#
# Room left in a comment for the batch's " (12 of 40)".
#
BATCH_SUFFIX_BYTES = 32


def _comment(plan: Plan, only: Collection[str] | None = None) -> str:
    """Every name the plan touches (in `only`, when given: one batch), or how many when they do not fit.

    Made from the names, the comment of an apply of a few hundred new objects
    went over the helper's 4096 bytes and the publish was refused (the scale
    scenario, 26-11-05); the counts always fit.
    """

    wanted = None if only is None else set(only)
    groups = [
        (verb, names)
        for verb, all_names in (
            ("added", plan.added),
            ("changed", plan.changed),
            ("removed", plan.removed),
        )
        if (names := [n for n in all_names if wanted is None or n in wanted])
    ]
    named = "From the terminal: " + "; ".join(
        f"{verb} {', '.join(names)}" for verb, names in groups
    )
    if len(named.encode("utf-8")) + BATCH_SUFFIX_BYTES <= MAX_COMMENT_BYTES:
        return named
    return "From the terminal: " + "; ".join(
        f"{verb} {labels.counted(len(names), 'object', 'objects')}" for verb, names in groups
    )


def batches(documents: Mapping[str, str | None]) -> list[list[str]]:
    """The names in their order, cut where the next would not fit one publish's request.

    Each batch is as large as the request takes (B483): the candidate is built
    whole for every publish, so the number of publishes is what an apply costs.
    An object is at most 256 KiB, and JSON at most triples a byte (`\\uXXXX` for
    two bytes, twelve for four; the YAML reader refuses control characters), so
    768 KiB is the most one takes in a request: below the room, and every batch
    holds at least one. A test holds that (raising `MAX_MODEL_BYTES` or
    `REQUEST_RESERVE` would break it silently otherwise).
    """

    room = changes_publish.room()
    empty = changes_publish.parts_bytes({"": None}) - len('"":null')
    cut: list[list[str]] = []
    batch: list[str] = []
    used = empty
    for name in documents:
        #
        # `"name":document` and the comma before all but the first: exactly
        # what `build_request` adds for it, so the batch is measured, not guessed.
        #
        size = changes_publish.parts_bytes({name: documents[name]}) - empty + (1 if batch else 0)
        if batch and used + size > room:
            cut.append(batch)
            batch, used = [], empty
            size -= 1
        batch.append(name)
        used += size
    if batch:
        cut.append(batch)
    return cut


def publish(
    cluster: str,
    plan: Plan,
    head: str,
    *,
    comment: str,
    allow_certificate_mismatch: bool,
    run_publish: RunPublish,
    check: bool = False,
) -> list[dict[str, Any]]:
    """One version for the plan, or one per batch of what the helper takes at once.

    Each batch is fenced on the version the one before it made, so a change
    somebody else published in between stops the run where it is rather than
    being overwritten. Returns what each publish answered.

    With `check` each batch is asked the whole publish and none is written, so
    each is checked against the version they all start from (K05).
    """

    cut = batches(plan.documents)
    if comment and len(cut) > 1:
        #
        # Each version's " (2 of 3)" goes after the comment; the helper would
        # refuse every batch for a comment with no room for it.
        #
        left = MAX_COMMENT_BYTES - BATCH_SUFFIX_BYTES
        if len(comment.encode("utf-8")) > left:
            raise Refused(
                "bad_input",
                f"the comment is longer than {left} bytes, which leaves no room for the batch "
                f"number ({labels.counted(len(cut), 'version')} are published)",
            )
    answers: list[dict[str, Any]] = []
    for number, batch in enumerate(cut, start=1):
        suffix = f" ({number} of {len(cut)})" if len(cut) > 1 else ""
        request = changes_publish.build_request(
            cluster,
            new_request_id(),
            expected_head=head,
            comment=(comment or _comment(plan, batch)) + suffix,
            objects={name: plan.documents[name] for name in batch},
            allow_certificate_mismatch=allow_certificate_mismatch,
            check=check,
        )
        try:
            result = answer_of(
                run_publish(request), changes_publish.OPERATION, changes=True, check=check
            )
        except Refused as refused:
            if check or not answers:
                #
                # A check writes nothing, so a refusal in a later batch is an
                # ordinary refusal: nothing was published.
                #
                raise
            raise PartlyDone(
                Refused(
                    refused.code,
                    f"{refused}; {labels.counted(len(answers), 'earlier batch', 'earlier batches')} published",
                    refused.exit_code,
                    refused.details,
                ),
                answers,
            ) from refused
        answers.append(dict(result))
        head = str(result.get("hash") or head)
    return answers


def _summary(
    plan: Plan,
    *,
    check: bool,
    versions: Sequence[Mapping[str, Any]],
    checked: Sequence[Mapping[str, Any]] = (),
    published: Collection[str] | None = None,
    unknown: Collection[str] = (),
) -> dict[str, Any]:
    """`published` names what the published batches carried; None means all of the plan.

    `unknown` is the batch that answered nothing: it may be published, so it is
    not said to be unpublished either.
    """

    changed = (not plan.empty) and (check or any(v.get("changed") for v in versions))

    def part(names: Sequence[str]) -> list[str]:
        return [name for name in names if published is None or name in published]

    return {
        "changed": changed,
        "check": check,
        "added": part(plan.added),
        "updated": part(plan.changed),
        "removed": part(plan.removed),
        "not_published": []
        if published is None
        else [n for n in plan.documents if n not in published and n not in unknown],
        "unchanged": list(plan.unchanged),
        "versions": [
            {"version": v.get("version"), "hash": v.get("hash"), "changed": v.get("changed")}
            for v in versions
        ],
        "deployment_required": any(v.get("deployment_required") for v in versions),
        #
        # As each publish reported them (finding 72), and each check.
        #
        "unresolved_servers": list(
            dict.fromkeys(
                str(name)
                for v in (*versions, *checked)
                for name in v.get("unresolved_servers") or ()
            )
        ),
        #
        # The names a publish's time for lookups ran out before (B483).
        #
        "unasked_servers": list(
            dict.fromkeys(
                str(name) for v in (*versions, *checked) for name in v.get("unasked_servers") or ()
            )
        ),
        #
        # The servers that are the proxy's own listener; the publish knows the
        # VIPs, and answers a `--check` too.
        #
        "own_listener_servers": list(
            dict.fromkeys(
                str(said)
                for v in (*versions, *checked)
                for said in v.get("own_listener_servers") or ()
            )
        ),
        #
        # Read from the documents rather than the publish, so `--check` says it
        # too: the editor's warning (26-11-03), in the same words.
        #
        "check_tls_mismatches": _tls_mismatches(plan),
        #
        # Likewise: an exception another one on the same object covers lets
        # nothing more through (B601). A warning; the object is applied.
        #
        "covered_exceptions": _covered_exceptions(plan),
        #
        # And one whose rule does not read its field lets nothing through
        # (B605): refused when new, said when the object already has it.
        #
        "unread_exceptions": _unread_exceptions(plan),
        #
        # A deny rule an earlier one leaves nothing to (26-12-25).
        #
        "shadowed_rules": _shadowed_rules(plan),
        #
        # Nodes that were not asked what an object now needs from them (W05).
        #
        "unchecked_nodes": _unchecked(versions, checked, "unchecked_nodes"),
        "unchecked_features": _unchecked(versions, checked, "unchecked_features"),
        "unchecked_reason": _unchecked_reason(versions, checked),
    }


def _unchecked(
    versions: Sequence[Mapping[str, Any]], checked: Sequence[Mapping[str, Any]], key: str
) -> list[str]:
    return sorted({str(name) for v in (*versions, *checked) for name in v.get(key) or ()})


def _unchecked_reason(
    versions: Sequence[Mapping[str, Any]], checked: Sequence[Mapping[str, Any]]
) -> str | None:
    """Why they were not asked: `no_answer` wins, as it is the one a person can act on at once."""

    reasons = {v.get("unchecked_reason") for v in (*versions, *checked)}
    for reason in (held_ports.NO_ANSWER, held_ports.NO_STATUS_IDENTITY):
        if reason in reasons:
            return reason
    return None


def _tls_mismatches(plan: Plan) -> list[str]:
    said: list[str] = []
    for name, document in plan.documents.items():
        if document is None:
            continue
        try:
            proxy = load_proxy(name, document.encode())
        except ModelError:
            continue
        said.extend(f"{name}: {sentence}" for sentence in check_policy.tls_mismatches(proxy))
    return said


def _shadowed_rules(plan: Plan) -> list[str]:
    said: list[str] = []
    for name, document in plan.documents.items():
        if document is None:
            continue
        try:
            proxy = load_proxy(name, document.encode())
        except ModelError:
            continue
        said.extend(f"{name}: {sentence}" for sentence in rule_order.warnings(proxy))
    return said


def _covered_exceptions(plan: Plan) -> list[str]:
    said: list[str] = []
    for name, document in plan.documents.items():
        if document is None:
            continue
        try:
            proxy = load_proxy(name, document.encode())
        except ModelError:
            continue
        if proxy.waf is not None:
            said.extend(
                waf_scope.coverage_warnings(name, proxy.waf.exceptions, proxy.waf.patch_exceptions)
            )
    return said


def _unread_exceptions(plan: Plan) -> list[str]:
    said: list[str] = []
    reads = crs.installed_reads()
    for name, document in plan.documents.items():
        if document is None:
            continue
        try:
            proxy = load_proxy(name, document.encode())
        except ModelError:
            continue
        if proxy.waf is not None:
            said.extend(waf_scope.unread_warnings(name, proxy.waf.exceptions, reads))
    return said


NAMES_SHOWN = server_names.SAID_ONE_BY_ONE


def _render(cluster: str, plan: Plan, summary: Mapping[str, Any], writer: TextIO) -> None:
    if plan.empty:
        writer.write(
            f"{cluster}: nothing to change ({labels.counted(len(plan.unchanged), 'object')} as stored).\n"
        )
        return
    lead = "Would" if summary["check"] else "Did"
    for verb, key in (("add", "added"), ("change", "updated"), ("remove", "removed")):
        for name in summary[key]:
            writer.write(f"{lead} {verb} {name}\n")
    for name in summary["updated"]:
        writer.write(plan.diffs.get(name, ""))
    if summary["not_published"]:
        names = summary["not_published"]
        shown = ", ".join(names[:NAMES_SHOWN]) + (", ..." if len(names) > NAMES_SHOWN else "")
        writer.write(
            f"Not published: {labels.counted(len(names), 'object', 'objects')} ({shown}). "
            "Run the same command again to publish them.\n"
        )
    for version in summary["versions"]:
        writer.write(f"Published version {version['version']} of {cluster}.\n")
    for sentence in server_names.warnings(summary["unresolved_servers"]):
        writer.write(f"WARNING: {sentence}\n")
    if summary["unasked_servers"]:
        writer.write(f"WARNING: {server_names.unasked_warning(summary['unasked_servers'])}\n")
    for sentence in summary["own_listener_servers"]:
        writer.write(f"WARNING: {sentence}\n")
    for sentence in summary["check_tls_mismatches"]:
        writer.write(f"WARNING: {sentence}\n")
    for sentence in summary["covered_exceptions"]:
        writer.write(f"WARNING: {sentence}\n")
    for sentence in summary["unread_exceptions"]:
        writer.write(f"WARNING: {sentence}\n")
    for sentence in summary["shadowed_rules"]:
        writer.write(f"WARNING: {sentence}\n")
    if summary["unchecked_nodes"]:
        writer.write(
            "WARNING: "
            + held_ports.unchecked_warning(
                summary["unchecked_nodes"],
                summary["unchecked_features"],
                summary["unchecked_reason"],
            )
            + "\n"
        )
    if summary["deployment_required"]:
        writer.write(f"Deploy it with: haprion-deploy -c {cluster}\n")


def main(
    command: str,
    argv: list[str],
    *,
    run_helper: RunHelper,
    run_publish: RunPublish = run_publish_helper,
    stream_out: TextIO | None = None,
    stream_err: TextIO | None = None,
) -> int:
    writer: TextIO = stream_out or sys.stdout
    errors: TextIO = stream_err or sys.stderr
    args = _parser(command).parse_args(argv)
    cluster = str(args.cluster)
    #
    # The document names a cluster once the engine has found it, not before: a
    # file that cannot be read says nothing about a cluster (W10).
    #
    found: str | None = None
    try:
        problem = comment_problem(args.comment) if args.comment else None
        if problem:
            raise Refused("bad_input", f"the comment {problem}")
        wanted = read_files(args.targets) if command == "apply" else {}
        if command == "apply" and not wanted and args.prune:
            raise Refused(
                "nothing",
                "no object files found, and --prune would remove every object; nothing was changed",
            )
        head, current = stored(answer_of(run_helper(cluster, new_request_id()), "objects"))
        found = cluster
        plan = (
            plan_apply(wanted, current, prune=args.prune)
            if command == "apply"
            else plan_remove(args.targets, current)
        )
        versions: list[dict[str, Any]] = []
        checked: list[dict[str, Any]] = []
        if not plan.empty:
            if head is None:
                raise Refused("no_head", f"{cluster} has nothing committed to publish against")
            answers = publish(
                cluster,
                plan,
                head,
                comment=args.comment,
                allow_certificate_mismatch=bool(getattr(args, "allow_certificate_mismatch", False)),
                run_publish=run_publish,
                check=args.check,
            )
            if args.check:
                checked = answers
            else:
                versions = answers
    except PartlyDone as stopped:
        cut = batches(plan.documents)
        carried = {name for batch in cut[: len(stopped.done)] for name in batch}
        silent = cut[len(stopped.done)] if stopped.code == "helper_silent" else []
        summary = _summary(
            plan, check=False, versions=stopped.done, published=carried, unknown=silent
        )
        errors.write(stopped.report())
        if args.json:
            return write_document(
                writer, envelope(OPERATION, cluster, summary, stopped), stopped.exit_code
            )
        _render(cluster, plan, summary, writer)
        return stopped.exit_code
    except Refused as refused:
        if args.json:
            write_document(writer, envelope(OPERATION, found, None, refused), refused.exit_code)
        else:
            errors.write(refused.report())
        return refused.exit_code
    summary = _summary(plan, check=args.check, versions=versions, checked=checked)
    if args.json:
        write_document(writer, envelope(OPERATION, cluster, summary, None), 0)
    else:
        _render(cluster, plan, summary, writer)
    return 0
