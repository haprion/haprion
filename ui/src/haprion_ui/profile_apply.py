"""``haprion-profiles apply`` - DNS and NDES profiles from a file (Fas 23, B293).

The terminal's way to the certificate profiles: the DNS provider credentials
`dns-01` issuance reads, and the NDES endpoints and challenges SCEP reads.
Each listed profile is sealed by the form's own code against the
installation's profile key, stored as the web stores it, and made real by the
same `*_profile_apply` job, which the worker runs through the root helper.

The credentials are sealed and cannot be compared, so a stored profile is
left as it is unless it must change - an NDES endpoint that differs - or
`--replace <id>` asks. The same file twice changes nothing once every profile
is in effect, as the profiles page reads it from the jobs; one whose apply
failed, or never ran, is applied again for the revision stored. A DNS profile's
provider is fixed once stored, as in the interface: another provider is
another profile. `--prune` removes the stored profiles of a kind the file
lists and does not name; a kind the file leaves out is left alone.

Only one certificate job may be queued at a time (the queue's rule, the
publisher's lock), so each change is queued, then waited for, before the
next: the command ends when the worker has applied the last of them, or
says which one did not apply and stops there.

    dns_profiles:
      - id: cloudflare-main
        provider: cloudflare
        fields: {api_token: "..."}
    ndes_profiles:
      - id: corp-ca
        endpoint: https://ndes.example.com/certsrv/mscep/mscep.dll
        challenge: "..."
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
import time
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from haprion import exit_codes, ndes_profiles
from haprion.cli import arguments
from haprion.config import load_policy
from haprion.dns_profile_keys import DnsProfilePublicKey, KeyFileError, read_public_key
from haprion.dns_profiles import PROFILE_ID, ProfileError

from haprion_ui import (
    config,
    db,
    dns_profile_form,
    job_wait,
    jobs,
    labels,
    ndes_profile_form,
    tool_answer,
)
from haprion_ui.admin import AdminError, actor_name, connect, load_environment

OPERATION = "profiles_apply"
LIST_OPERATION = "profiles_list"
MAX_FILE_BYTES = 256 * 1024
MAX_PROFILES = 64
WAIT_SECONDS = job_wait.WAIT_SECONDS


class ApplyError(tool_answer.ToolError):
    """What is wrong with the file or the change, as the form would say it."""


@dataclass(frozen=True, slots=True)
class Kind:
    name: str
    section: str
    operation: str
    listed: Callable[[Any], list[db.DnsProfile]]
    create: Callable[..., db.DnsProfile]
    replace: Callable[..., db.DnsProfile]
    status: Callable[..., dns_profile_form.ProfileStatus]


DNS = Kind(
    "dns",
    "dns_profiles",
    "dns_profile_apply",
    db.dns_profiles,
    db.create_dns_profile,
    db.replace_dns_profile,
    dns_profile_form.profile_status,
)
NDES = Kind(
    "ndes",
    "ndes_profiles",
    "ndes_profile_apply",
    db.ndes_profiles,
    db.create_ndes_profile,
    db.replace_ndes_profile,
    ndes_profile_form.profile_status,
)
KINDS = (DNS, NDES)
BY_SECTION = {kind.section: kind for kind in KINDS}


@dataclass(frozen=True, slots=True)
class Wanted:
    kind: Kind
    profile_id: str
    provider_id: str
    values: dict[str, str] = field(repr=False)


@dataclass(frozen=True, slots=True)
class Change:
    kind: Kind
    profile_id: str
    action: str
    """`create`, `replace`, `apply` (the stored revision again) or `remove`."""

    revision: int
    previous: int | None = None
    """The stored revision a `replace` was planned from."""

    sealed: dns_profile_form.Sealed | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class Plan:
    changes: tuple[Change, ...]
    unchanged: tuple[str, ...]


def profile_id_of(text: str) -> str:
    """An ID as the file takes it: trimmed and lower-cased (the pattern is lower case)."""

    return text.strip().lower()


def _text(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise ApplyError(f"{where} must be text")
    return value


def _field_text(value: object, where: str) -> str:
    """One field as the form would have posted it: text, a number, or a list of lines.

    Anything else is refused rather than turned into its Python spelling: a
    YAML `null` must not be sealed as the word `None`, nor `true` as `True`.
    """

    if isinstance(value, str):
        return value
    if isinstance(value, int | float) and not isinstance(value, bool):
        return str(value)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return "\n".join(value)
    raise ApplyError(f"{where} must be text, a number or a list of text")


def read_file(path: Path) -> dict[str, list[Wanted]]:
    """The listed profiles by section; a section the file leaves out is absent."""

    document, mode = tool_answer.read_yaml_file(path, MAX_FILE_BYTES, ApplyError)
    sections = BY_SECTION
    if not isinstance(document, Mapping) or not document:
        raise ApplyError(f"{path}: the file holds dns_profiles, ndes_profiles or both")
    unknown = sorted(str(key) for key in document if key not in sections)
    if unknown:
        raise ApplyError(
            f"{path}: unknown {labels.noun(len(unknown), 'section')}: {', '.join(unknown)}"
        )
    found: dict[str, list[Wanted]] = {}
    for section, entries in document.items():
        kind = sections[section]
        if entries is None:
            entries = []
        if not isinstance(entries, list) or len(entries) > MAX_PROFILES:
            raise ApplyError(f"{path}: {section} is a list of at most {MAX_PROFILES} profiles")
        wanted: list[Wanted] = []
        seen: set[str] = set()
        for number, entry in enumerate(entries, start=1):
            where = f"{path}: {section} {number}"
            if not isinstance(entry, Mapping):
                raise ApplyError(f"{where} must be a mapping")
            allowed = (
                {"id", "provider", "fields"} if kind is DNS else {"id", "endpoint", "challenge"}
            )
            extra = sorted(str(key) for key in entry if key not in allowed)
            if extra:
                raise ApplyError(
                    f"{where} has unknown {labels.noun(len(extra), 'field')}: {', '.join(extra)}"
                )
            profile_id = profile_id_of(_text(entry.get("id"), f"{where} id"))
            if profile_id in seen:
                raise ApplyError(f"{where}: {profile_id} is listed twice")
            seen.add(profile_id)
            if kind is DNS:
                given = entry.get("fields")
                given = {} if given is None else given
                if not isinstance(given, Mapping):
                    raise ApplyError(f"{where}: fields maps a field to its value")
                values = {
                    str(name): _field_text(value, f"{where} fields.{name}")
                    for name, value in given.items()
                }
                provider_id = _text(entry.get("provider"), f"{where} provider")
            else:
                values = {
                    "endpoint": _text(entry.get("endpoint"), f"{where} endpoint"),
                    "challenge": _text(entry.get("challenge", ""), f"{where} challenge"),
                }
                provider_id = "ndes"
            wanted.append(Wanted(kind, profile_id, provider_id, values))
        found[section] = wanted
    if any(found.values()) and mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise ApplyError(
            f"{path} carries credentials and may be read by others than its owner; "
            "make it mode 0600"
        )
    return found


def document(connection: Any) -> dict[str, Any]:
    """The stored profiles as the file `read_file` takes, without a credential.

    The values are sealed and never read back; applied to the installation it
    came from, every profile is as stored. A new installation needs the
    `fields` (DNS) or the `challenge` (NDES) added.
    """

    return {
        DNS.section: [
            {"id": row.id, "provider": row.provider_id} for row in DNS.listed(connection)
        ],
        NDES.section: [{"id": row.id, "endpoint": row.endpoint} for row in NDES.listed(connection)],
    }


def _seal(
    wanted: Wanted, public_key: DnsProfilePublicKey, *, revision: int, taken: Sequence[str]
) -> dns_profile_form.Sealed:
    try:
        if wanted.kind is DNS:
            return dns_profile_form.seal_submission(
                dns_profile_form.ProfileForm(wanted.profile_id, wanted.provider_id, wanted.values),
                public_key,
                revision=revision,
                taken=taken,
            )
        return ndes_profile_form.seal_submission(
            ndes_profile_form.ProfileForm(wanted.profile_id, values=wanted.values),
            public_key,
            revision=revision,
            taken=taken,
        )
    except dns_profile_form.FormProblem as problem:
        raise ApplyError(f"{wanted.kind.section} {wanted.profile_id}: {problem}") from problem


def _endpoint(value: str) -> str:
    try:
        return ndes_profiles.check_endpoint(value)
    except ProfileError:
        return value


def standing_of(
    stored: Mapping[str, Sequence[db.DnsProfile]],
    jobs: Mapping[str, Sequence[Any]],
    *,
    writes: bool,
) -> dict[str, dict[str, dns_profile_form.ProfileStatus]]:
    """Each stored profile's state, read from its jobs as the profiles page reads it.

    `jobs` are the apply jobs by kind name, newest first.
    """

    return {
        kind.section: {
            row.id: kind.status(row.id, row.revision, jobs.get(kind.name, ()), writes=writes)
            for row in stored.get(kind.section, ())
        }
        for kind in KINDS
    }


def plan(
    found: Mapping[str, Sequence[Wanted]],
    stored: Mapping[str, Sequence[db.DnsProfile]],
    public_key: DnsProfilePublicKey,
    *,
    replace: Sequence[str],
    prune: bool,
    servers: Collection[str],
    standing: Mapping[str, Mapping[str, dns_profile_form.ProfileStatus]],
    next_revision: Callable[[int], int],
) -> Plan:
    """What would change, with every new box sealed: a bad entry is refused before any write.

    An NDES profile's address must be a server the policy names (B385): one the
    form would not offer is refused here too, not when its job runs.

    A stored profile that is not in effect for its revision - its apply failed,
    never ran, or a later revision was not applied - is applied again as it is
    stored: the sealed box is in the row, so no credential is needed (K02).

    `next_revision` gives a new box the number it is sealed under, above the
    one it is asked about.
    """

    for wanted in found.get(NDES.section, ()):
        if _endpoint(wanted.values["endpoint"]) not in servers:
            raise ApplyError(
                f"ndes_profiles {wanted.profile_id}: {wanted.values['endpoint']} is not an NDES "
                "server confirmed on this manager; add it with haprion-ndes-server"
            )
    changes: list[Change] = []
    unchanged: list[str] = []
    asked = {profile_id_of(item) for item in replace}
    for section, wanted_list in found.items():
        rows = {row.id: row for row in stored.get(section, ())}
        taken = list(rows)
        for wanted in wanted_list:
            row = rows.get(wanted.profile_id)
            if row is None:
                revision = next_revision(0)
                sealed = _seal(wanted, public_key, revision=revision, taken=taken)
                changes.append(
                    Change(wanted.kind, wanted.profile_id, "create", revision, sealed=sealed)
                )
                continue
            if wanted.kind is DNS and row.provider_id != wanted.provider_id:
                raise ApplyError(
                    f"dns_profiles {wanted.profile_id} is stored for {row.provider_id}; "
                    "a profile keeps its provider - give the new one another id"
                )
            moved = wanted.kind is NDES and _endpoint(wanted.values["endpoint"]) != row.endpoint
            if moved or wanted.profile_id in asked:
                revision = next_revision(row.revision)
                sealed = _seal(wanted, public_key, revision=revision, taken=())
                changes.append(
                    Change(
                        wanted.kind,
                        wanted.profile_id,
                        "replace",
                        revision,
                        previous=row.revision,
                        sealed=sealed,
                    )
                )
            elif not standing[section][wanted.profile_id].usable:
                changes.append(Change(wanted.kind, wanted.profile_id, "apply", row.revision))
            else:
                unchanged.append(f"{wanted.kind.name}/{wanted.profile_id}")
        if prune:
            named = {wanted.profile_id for wanted in wanted_list}
            kind = BY_SECTION[section]
            changes.extend(
                Change(kind, row.id, "remove", row.revision)
                for row in stored.get(section, ())
                if row.id not in named
            )
    unknown = asked - {
        wanted.profile_id for wanted_list in found.values() for wanted in wanted_list
    }
    if unknown:
        raise ApplyError(f"--replace names a profile the file does not list: {sorted(unknown)}")
    return Plan(tuple(changes), tuple(unchanged))


def _queue(connection: Any, change: Change, *, actor: str) -> db.Job:
    """The row and its job in one transaction, as the web saves a profile."""

    payload: dict[str, Any] = {"profile": change.profile_id, "revision": change.revision}
    sealed = change.sealed
    try:
        if change.action == "remove":
            payload["remove"] = True
        elif sealed is not None:
            extra = {"endpoint": sealed.endpoint} if change.kind is NDES else {}
            if change.action == "create":
                change.kind.create(
                    connection,
                    profile_id=sealed.profile_id,
                    name=sealed.name,
                    provider_id=sealed.provider_id,
                    revision=change.revision,
                    key_id=sealed.key_id,
                    ciphertext=sealed.ciphertext,
                    actor=actor,
                    **extra,
                )
            else:
                change.kind.replace(
                    connection,
                    profile_id=sealed.profile_id,
                    previous=change.previous,
                    revision=change.revision,
                    key_id=sealed.key_id,
                    ciphertext=sealed.ciphertext,
                    actor=actor,
                    name=sealed.name,
                    **extra,
                )
        job = db.queue_job(
            connection,
            operation=change.kind.operation,
            cluster=None,
            payload=payload,
            idempotency_key=uuid.uuid4(),
        )
    except (db.ProfileExists, db.ProfileMissing) as exc:
        raise ApplyError(
            f"{change.kind.section} {change.profile_id} changed while this ran; run it again",
            code="expected_target_changed",
            exit_code=exit_codes.BLOCKED,
        ) from exc
    except db.CertificateBusy as exc:
        raise ApplyError(
            jobs.not_finishing(exc.active, datetime.now(UTC), writes=True)
            or "A certificate job is already running. Wait for it to finish, then run this again.",
            code="operation_locked",
            exit_code=exit_codes.BLOCKED,
        ) from exc
    db.record_audit_event(
        connection,
        actor=actor,
        action="queue_job",
        cluster=None,
        request_id=job.request_id,
        detail={
            "operation": change.kind.operation,
            "job": job.id,
            "profile": change.profile_id,
            "revision": change.revision,
            "via": "cli",
            **({"remove": True} if change.action == "remove" else {}),
        },
    )
    return job


def summary(the_plan: Plan, *, check: bool, applied: Sequence[dict[str, Any]]) -> dict[str, Any]:
    return {
        "changed": bool(the_plan.changes),
        "check": check,
        "changes": [
            {"kind": change.kind.name, "profile": change.profile_id, "action": change.action}
            for change in the_plan.changes
        ],
        "jobs": list(applied),
        "unchanged": list(the_plan.unchanged),
    }


def _stopped(
    args: argparse.Namespace,
    the_plan: Plan | None,
    applied: Sequence[dict[str, Any]],
    code: str,
    message: str,
    exit_code: int,
) -> int:
    """A run that stopped: refused before anything, or after some profiles were applied.

    Each profile is applied by its job before the next is queued, so a run
    that stops at the second has applied the first. That was answered as a
    refusal "before anything was changed", with no result (review
    2026-10-22, 1B-3); it is `partial` now, with the jobs that ran.
    """

    if the_plan is None or not applied:
        return tool_answer.refusal(args, OPERATION, code, message, exit_code)
    result = summary(the_plan, check=False, applied=applied)
    took = any(entry["state"] == "done" for entry in applied)
    print(f"ERROR: {message}", file=sys.stderr)
    if args.json:
        if took:
            return tool_answer.partial(OPERATION, result, code, message)
        return tool_answer.failed(OPERATION, code, message, exit_code, result)
    for entry in applied:
        print(f"{entry['kind']} {entry['profile']}: job {entry['job']} {entry['state']}")
    return exit_codes.PARTIAL if took else exit_code


def confirmed_servers() -> list[str]:
    """The NDES servers the runtime policy names; root reads it, as the command runs."""

    ndes = load_policy().ndes
    return [server.endpoint for server in ndes.servers] if ndes is not None else []


def command_apply(args: argparse.Namespace, *, sleep: Callable[[float], None] = time.sleep) -> int:
    applied: list[dict[str, Any]] = []
    the_plan: Plan | None = None
    try:
        found = read_file(Path(args.file))
        settings = config.load()
        if settings.dns_profiles_public_key is None:
            raise ApplyError("this installation has no profile key ([dns_profiles] public_key)")
        try:
            public_key = read_public_key(settings.dns_profiles_public_key)
        except KeyFileError as exc:
            raise ApplyError(f"the profile key cannot be read: {exc}") from exc
        with connect(load_environment()) as connection:
            stored = {kind.section: kind.listed(connection) for kind in KINDS}
            standing = standing_of(
                stored,
                {kind.name: db.profile_jobs(connection, kind.operation) for kind in KINDS},
                writes=settings.management_writes,
            )
            connection.commit()
            the_plan = plan(
                found,
                stored,
                public_key,
                replace=args.replace,
                prune=args.prune,
                servers=confirmed_servers(),
                standing=standing,
                next_revision=(
                    (lambda after: after + 1)
                    if args.check
                    else (lambda after: db.next_definition_revision(connection, after=after))
                ),
            )
            # The numbers are drawn; other saves wait for theirs until this ends.
            connection.commit()
            if not args.check:
                refused = job_wait.in_turn(args.wait, len(the_plan.changes))
                if refused:
                    raise ApplyError(refused, exit_code=exit_codes.USAGE)
                actor = actor_name()
                for change in the_plan.changes:
                    job = _queue(connection, change, actor=actor)
                    connection.commit()
                    state, problem = job_wait.finished(
                        connection, job.id, wait=args.wait, sleep=sleep
                    )
                    applied.append(
                        {
                            "kind": change.kind.name,
                            "profile": change.profile_id,
                            "job": job.id,
                            "state": state,
                        }
                    )
                    if problem:
                        raise ApplyError(
                            f"{change.kind.section} {change.profile_id}: {problem}",
                            code="job_not_done",
                            exit_code=exit_codes.FAILED,
                        )
    except ApplyError as exc:
        return _stopped(args, the_plan, applied, exc.code, str(exc), exc.exit_code)
    except config.ConfigError as exc:
        return _stopped(args, the_plan, applied, "dependency_unavailable", str(exc), exc.exit_code)
    except psycopg.Error as exc:
        #
        # Here and not in `main`: a database lost after the first profile was
        # applied is a partial run, not a refusal with no result (review
        # 26-10-24, 07-07).
        #
        code, exit_code = tool_answer.database_failure(exc)
        return _stopped(args, the_plan, applied, code, f"database: {exc}", exit_code)
    result = summary(the_plan, check=args.check, applied=applied)
    if args.json:
        return tool_answer.done(OPERATION, result)
    if not the_plan.changes:
        print(f"nothing to change ({labels.counted(len(the_plan.unchanged), 'profile')} as listed)")
    lead = "would" if args.check else "did"
    #
    # Under `--wait 0` a job may still be on its way: said as queued, with its
    # id and state, not as done (review 26-12-03, K4).
    #
    waiting = {
        (entry["kind"], entry["profile"]): entry
        for entry in applied
        if job_wait.unfinished(entry["state"])
    }
    for change in the_plan.changes:
        again = " again" if change.action == "apply" else ""
        queued = waiting.get((change.kind.name, change.profile_id))
        if queued:
            print(
                f"queued {change.action} {change.kind.name} profile {change.profile_id}{again} "
                f"(job {queued['job']}, {queued['state']})"
            )
        else:
            print(f"{lead} {change.action} {change.kind.name} profile {change.profile_id}{again}")
    return 0


def command_remove(args: argparse.Namespace, *, sleep: Callable[[float], None] = time.sleep) -> int:
    """One profile removed, as the page's *Remove*; one already gone is no change.

    `--json` answers as `apply` does (`profiles_apply`), with the one removal.
    """

    kind = DNS if args.kind == "dns" else NDES
    profile = profile_id_of(args.profile)
    if not PROFILE_ID.fullmatch(profile):
        return tool_answer.refusal(
            args,
            OPERATION,
            "bad_input",
            f"{args.profile!r} is not a profile ID: lower-case letters, digits, dots, "
            "dashes and underscores, at most 32 characters",
            exit_codes.USAGE,
        )

    with connect(load_environment()) as connection:
        row = next((row for row in kind.listed(connection) if row.id == profile), None)
        connection.commit()
        if row is None:
            if args.json:
                return tool_answer.done(OPERATION, summary(Plan((), ()), check=False, applied=[]))
            else:
                print(f"no {kind.name} profile {profile}; nothing to change")
            return 0
        change = Change(kind, row.id, "remove", row.revision)
        try:
            job = _queue(connection, change, actor=actor_name())
            connection.commit()
            state, problem = job_wait.finished(connection, job.id, wait=args.wait, sleep=sleep)
        except ApplyError as exc:
            return tool_answer.refusal(args, OPERATION, exc.code, str(exc), exc.exit_code)
    applied = [{"kind": kind.name, "profile": row.id, "job": job.id, "state": state}]
    result = summary(Plan((change,), ()), check=False, applied=applied)
    if problem:
        #
        # Queued and run, or still waiting for the worker: not refused before
        # anything was changed, which is what this answered (1B-3).
        #
        message = f"{kind.section} {row.id}: {problem}"
        print(f"ERROR: {message}", file=sys.stderr)
        if args.json:
            return tool_answer.failed(OPERATION, "job_not_done", message, exit_codes.FAILED, result)
        return exit_codes.FAILED
    if args.json:
        return tool_answer.done(OPERATION, result)
    else:
        if job_wait.unfinished(state):
            print(f"queued removal of {kind.name} profile {row.id} (job {job.id}, {state})")
        else:
            print(f"removed {kind.name} profile {row.id} (job {job.id})")
    return 0


def command_list(args: argparse.Namespace) -> int:
    try:
        settings = config.load()
    except config.ConfigError as exc:
        return tool_answer.refusal(
            args, LIST_OPERATION, "dependency_unavailable", str(exc), exc.exit_code
        )
    with connect(load_environment()) as connection:
        rows = {kind.name: kind.listed(connection) for kind in KINDS}
        jobs = {kind.name: db.profile_jobs(connection, kind.operation) for kind in KINDS}
    shown: dict[str, list[dict[str, Any]]] = {
        kind.name: [
            {
                "id": row.id,
                "provider": row.provider_id,
                "revision": row.revision,
                **({"endpoint": row.endpoint} if kind.name == "ndes" else {}),
                #
                # The state `apply` acts on and the profiles page shows: a profile
                # that is not in effect is applied again by the next `apply`.
                #
                "status": _standing(
                    kind.status(
                        row.id,
                        row.revision,
                        jobs.get(kind.name, ()),
                        writes=settings.management_writes,
                    )
                ),
            }
            for row in rows[kind.name]
        ]
        for kind in KINDS
    }
    if args.json:
        return tool_answer.done(LIST_OPERATION, shown)
    for name, listed in shown.items():
        for entry in listed:
            print(
                f"{name:<5} {entry['id']:<33} {entry['provider']:<16} "
                f"revision {entry['revision']:<4} {entry['status']['label']}"
            )
    return 0


def _standing(status: dns_profile_form.ProfileStatus) -> dict[str, Any]:
    return {"label": status.label, "usable": status.usable}


def build_parser() -> argparse.ArgumentParser:
    parser = arguments.ArgumentParser(
        prog="haprion-profiles",
        description="DNS and NDES profiles for certificate issuance. Root only.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    apply = subcommands.add_parser("apply", help="store and apply a file's profiles where needed")
    apply.add_argument("file")
    apply.add_argument("--check", action="store_true", help="say what would change; change nothing")
    apply.add_argument("--json", action="store_true")
    apply.add_argument(
        "--replace",
        action="append",
        default=[],
        metavar="ID",
        help="seal and store this profile's credentials again; they cannot be compared",
    )
    apply.add_argument(
        "--prune", action="store_true", help="remove stored profiles of a listed kind not named"
    )
    apply.add_argument(
        "--wait",
        type=job_wait.seconds,
        default=WAIT_SECONDS,
        help="seconds to wait for each job; 0 queues one change and does not wait",
    )
    remove = subcommands.add_parser("remove", help="remove one stored profile")
    remove.add_argument("kind", choices=("dns", "ndes"))
    remove.add_argument("profile")
    remove.add_argument(
        "--wait",
        type=job_wait.seconds,
        default=WAIT_SECONDS,
        help="seconds to wait for the job; 0 does not wait",
    )
    remove.add_argument("--json", action="store_true")
    listing = subcommands.add_parser("list", help="the stored profiles; never a credential")
    listing.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    contract = LIST_OPERATION if args.command == "list" else OPERATION
    if os.geteuid() != 0:
        return tool_answer.refusal(
            args, contract, "not_root", "run this with sudo", exit_codes.NOT_ROOT
        )
    try:
        commands = {"apply": command_apply, "remove": command_remove, "list": command_list}
        return commands[args.command](args)
    except AdminError as exc:
        return tool_answer.refusal(args, contract, exc.code, str(exc), exc.exit_code)
    except psycopg.Error as exc:
        return tool_answer.database_refusal(args, contract, exc)


def _entry() -> None:  # pragma: no cover - console script shim
    sys.exit(main())
