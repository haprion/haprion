"""haprion-settings - the interface's own settings, from a root shell (Fas 23, B293).

What *Settings* sets for the interface itself - *External monitoring*, the
feature switches, where the virtual patches come from and how often, and sign-in
through an OIDC provider - for automation: `show` reads them and `apply`
writes a file's worth of them where they differ (see `settings_apply`).
`accept-patches` sends a version of the virtual patches that was held, as the
page's *Accept*. Root connects as `haprion-user` does, as the
migration role, and reads `ui.toml` for what the web would know: the cluster
list before the poller's, how old a backup reading may be, and the key the
client secret is sealed against.
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg
from haprion import exit_codes, vpatch_store
from haprion.cli import arguments

from haprion_ui import (
    backups,
    config,
    db,
    feature_switch,
    features,
    job_wait,
    labels,
    settings_apply,
    tool_answer,
    vpatch_form,
)
from haprion_ui.admin import AdminError, actor_name, connect, load_environment


def known_clusters(connection: Any, settings: config.Config) -> tuple[tuple[str, ...], bool]:
    """The poller's list of clusters and True, or `ui.toml`'s and False before it has read one."""

    clusters = db.cluster_list(connection)
    # Empty is an answer (B302): no cluster yet, or the last one removed.
    return (clusters, True) if clusters is not None else (settings.clusters, False)


def _readings(connection: Any, settings: config.Config) -> feature_switch.Readings:
    """What a switch needs besides its row, read as the web's sources read it."""

    def listed() -> tuple[tuple[str, ...], bool]:
        return known_clusters(connection, settings)

    def kept(rows: list[Any]) -> list[Any]:
        clusters, polled = listed()
        return [row for row in rows if not polled or getattr(row, "cluster", None) in clusters]

    return feature_switch.Readings(
        backup_overview=lambda: backups.build_backup_overview(
            listed()[0],
            kept(db.cluster_backups(connection)),
            stale_after=settings.poller.stale_after,
        ),
        objects=lambda: kept(db.cluster_objects(connection)),
        restore_waiting=lambda: feature_switch.restore_waiting(connection),
    )


def _read_secret(args: argparse.Namespace) -> str | None:
    if not args.oidc_secret_stdin:
        return None
    line = sys.stdin.readline().removesuffix("\n").removesuffix("\r")
    if not line:
        raise settings_apply.ApplyError("--oidc-secret-stdin read an empty line")
    return line


def command_apply(args: argparse.Namespace, *, sleep: Callable[[float], None] = time.sleep) -> int:
    outcome = settings_apply.Outcome()
    queued: list[db.Job] = []
    saved = False
    try:
        wanted = settings_apply.read_file(Path(args.file))
        piped = _read_secret(args)
        if piped is not None and wanted.oidc is None:
            raise settings_apply.ApplyError("--oidc-secret-stdin given, but the file has no oidc")
        settings = config.load()
        with connect(load_environment()) as connection:
            actor = actor_name()
            if wanted.status_access is not None:
                outcome.status_access = settings_apply.apply_status_access(
                    connection, wanted.status_access, actor=actor
                )
            if wanted.patching is not None:
                outcome.virtual_patching = settings_apply.apply_patching(
                    connection,
                    wanted.patching,
                    actor=actor,
                    wanted=wanted.features.get(features.VIRTUAL_PATCHING),
                    queued=queued,
                )
            if wanted.features:
                outcome.features = settings_apply.apply_features(
                    connection,
                    wanted.features,
                    actor=actor,
                    readings=_readings(connection, settings),
                    queued=queued,
                )
            if args.check:
                #
                # The switches ran their refusals for real; nothing they wrote
                # is kept. The provider section is planned, not written.
                #
                connection.rollback()
            stopped: settings_apply.SavedThenStopped | None = None
            if wanted.oidc is not None:
                try:
                    outcome.oidc = settings_apply.apply_oidc(
                        connection,
                        wanted.oidc,
                        actor=actor,
                        check=args.check,
                        public_key=settings.oidc_public_key,
                        replace_secret=args.replace_oidc_secret,
                        piped_secret=piped,
                    )
                except settings_apply.SavedThenStopped as error:
                    #
                    # The provider section committed, and the rest of the file
                    # with it, before it stopped (review 26-10-30, E5): that is
                    # saved, and the jobs it queued still run.
                    #
                    outcome.oidc = error.answer
                    stopped = error
                    connection.rollback()
            if args.check:
                connection.rollback()
            else:
                if stopped is None:
                    connection.commit()
                saved = True
                #
                # Node backups on starts the schedules it stopped as jobs. A
                # schedule set right after this (`haprion-backup-schedule`)
                # must not be overwritten by one of them running later, so
                # the command ends when they have run - and so does the one
                # that writes the virtual patches' settings.
                #
                for job in queued:
                    _state, problem = job_wait.finished(
                        connection, job.id, wait=args.wait, sleep=sleep
                    )
                    if problem:
                        about = (
                            "virtual patching"
                            if job.operation == vpatch_form.OPERATION
                            else f"backup schedule for {job.cluster}"
                        )
                        raise settings_apply.ApplyError(f"{about}: {problem}", code="job_not_done")
                if stopped is not None:
                    raise stopped
    except settings_apply.ApplyError as exc:
        if saved:
            #
            # The settings are written; a backup schedule job they started did
            # not finish. That is what happened, not a refusal of the file
            # (review 2026-10-22, 1B-3).
            #
            return _saved_then_stopped(args, outcome, exc.code, str(exc))
        return tool_answer.refusal(
            args, settings_apply.OPERATION, exc.code, str(exc), exc.exit_code
        )
    except psycopg.Error as exc:
        if saved:
            #
            # Committed before the database went: the settings stand, as they
            # do when a schedule job does not finish (review 26-10-24, 07-07).
            #
            code, _exit = tool_answer.database_failure(exc)
            return _saved_then_stopped(args, outcome, code, f"database: {exc}")
        return tool_answer.database_refusal(args, settings_apply.OPERATION, exc)
    except config.ConfigError as exc:
        return tool_answer.refusal(
            args, settings_apply.OPERATION, "dependency_unavailable", str(exc), exc.exit_code
        )
    result = settings_apply.summary(outcome, check=args.check)
    if args.json:
        return tool_answer.done(settings_apply.OPERATION, result)
    lead = "would" if args.check else "did"
    if outcome.status_access:
        for network in outcome.status_access["added"]:
            print(f"{lead} allow {network} to ask /status/")
        for network in outcome.status_access["removed"]:
            print(f"{lead} stop {network} asking /status/")
    for name, enabled in outcome.features.items():
        print(f"{lead} turn {name} {'on' if enabled else 'off'}")
    if outcome.virtual_patching:
        again = " again" if outcome.virtual_patching["applied_again"] else ""
        for name, source in outcome.virtual_patching["sources"].items():
            print(
                f"{lead} set the virtual patches of {name} to be fetched from {source['url']} "
                f"every {source['every_hours']} h{again}"
            )
    if outcome.oidc:
        if outcome.oidc["fields"]:
            print(f"{lead} change the OIDC provider: {', '.join(outcome.oidc['fields'])}")
        if outcome.oidc["enabled"] is not None:
            state = "on" if outcome.oidc["enabled"] else "off"
            print(f"{lead} turn sign-in through the provider {state}")
        if outcome.oidc.get("sessions_ended"):
            print(f"{labels.counted(outcome.oidc['sessions_ended'], 'session')} ended")
        if outcome.oidc["sealing"] == "kept":
            print(
                "the stored client secret was kept: it cannot be compared; "
                "--replace-oidc-secret replaces it"
            )
    if not outcome.changed:
        print("nothing to change")
    return 0


def _saved_then_stopped(
    args: argparse.Namespace, outcome: settings_apply.Outcome, code: str, message: str
) -> int:
    result = settings_apply.summary(outcome, check=False)
    if args.json:
        return tool_answer.partial(settings_apply.OPERATION, result, code, message)
    print(f"ERROR: the settings were saved, but {message}", file=sys.stderr)
    return exit_codes.PARTIAL


def command_accept(args: argparse.Namespace, *, sleep: Callable[[float], None] = time.sleep) -> int:
    """The version of the virtual patches held for being much smaller, sent (B628)."""

    try:
        with connect(load_environment()) as connection:
            job, answer = settings_apply.accept_patches(
                connection, actor=actor_name(), source=args.source
            )
            connection.commit()
            _state, problem = job_wait.finished(connection, job.id, wait=args.wait, sleep=sleep)
    except settings_apply.ApplyError as exc:
        return tool_answer.refusal(
            args, settings_apply.OPERATION, exc.code, str(exc), exc.exit_code
        )
    result = settings_apply.summary(settings_apply.Outcome(virtual_patching=answer), check=False)
    if problem:
        message = f"the acceptance was queued, but {problem}"
        if args.json:
            return tool_answer.partial(settings_apply.OPERATION, result, "job_not_done", message)
        print(f"ERROR: {message}", file=sys.stderr)
        return exit_codes.PARTIAL
    if args.json:
        return tool_answer.done(settings_apply.OPERATION, result)
    accepted = answer["accepted"]
    print(
        f"accepted version {accepted['version']} of {accepted['source']}, "
        f"{accepted['patches']} rules; it is being sent"
    )
    return 0


SHOW_OPERATION = "settings_show"


def command_show(args: argparse.Namespace) -> int:
    with connect(load_environment()) as connection:
        shown = settings_apply.document(connection)
        provider = db.oidc_provider(connection)
    access: list[str] = shown["status_access"]
    switches: dict[str, bool] = shown["features"]
    patching: dict[str, Any] | None = shown.get("virtual_patching")
    shown["oidc"] = None
    if provider is not None:
        shown["oidc"] = {
            **settings_apply.provider_fields(provider),
            "client_secret": "set" if provider.client_secret_sealed else None,
            "verified": provider.verified,
        }
    if args.json:
        return tool_answer.done(SHOW_OPERATION, shown)
    print("status_access: " + (", ".join(access) or "(off)"))
    for name, enabled in switches.items():
        print(f"feature {name}: {'on' if enabled else 'off'}")
    if patching is not None:
        for name, source in patching["sources"].items():
            print(f"virtual_patching {name}: {source['url']}, every {source['every_hours']} h")
    if shown["oidc"] is not None:
        oidc = shown["oidc"]
        state = "on" if oidc["enabled"] else "off"
        verified = "verified" if oidc["verified"] else "not verified"
        print(f"oidc: {state}, {verified}, issuer {oidc['issuer'] or '(none)'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = arguments.ArgumentParser(
        prog="haprion-settings",
        description="The interface's own settings: External monitoring, features, virtual patching, "
        "OIDC. Root only.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    apply = subcommands.add_parser("apply", help="write a file's settings where they differ")
    apply.add_argument("file")
    apply.add_argument("--check", action="store_true", help="say what would change; change nothing")
    apply.add_argument("--json", action="store_true")
    apply.add_argument(
        "--replace-oidc-secret",
        action="store_true",
        help="seal and store the client secret even though issuer and client are unchanged",
    )
    apply.add_argument(
        "--wait",
        type=job_wait.seconds,
        default=job_wait.WAIT_SECONDS,
        help="seconds to wait for each job the file queues; 0 does not wait",
    )
    apply.add_argument(
        "--oidc-secret-stdin",
        action="store_true",
        help="read the client secret from one line on stdin instead of the file",
    )
    accept = subcommands.add_parser(
        "accept-patches",
        help="send the version of the virtual patches held for being much smaller",
    )
    accept.add_argument("--json", action="store_true")
    accept.add_argument(
        "--source",
        choices=tuple(vpatch_store.KIND),
        help="whose version, when more than one source has one held",
    )
    accept.add_argument(
        "--wait",
        type=job_wait.seconds,
        default=job_wait.WAIT_SECONDS,
        help="seconds to wait for the job; 0 does not wait",
    )
    show = subcommands.add_parser("show", help="what is set now; the client secret never")
    show.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    contract = SHOW_OPERATION if args.command == "show" else settings_apply.OPERATION
    if os.geteuid() != 0:
        return tool_answer.refusal(
            args, contract, "not_root", "run this with sudo", exit_codes.NOT_ROOT
        )
    try:
        if args.command == "apply":
            return command_apply(args)
        return command_accept(args) if args.command == "accept-patches" else command_show(args)
    except AdminError as exc:
        return tool_answer.refusal(args, contract, exc.code, str(exc), exc.exit_code)
    except psycopg.Error as exc:
        return tool_answer.database_refusal(args, contract, exc)


def _entry() -> None:  # pragma: no cover - console script shim
    sys.exit(main())
