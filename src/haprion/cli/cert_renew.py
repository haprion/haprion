"""Renew every certbot lineage that is due, then every NDES certificate.

What the renewal timer runs. It ends by publishing the registry and rolling out
what is still due, whether or not anything renewed (`redistribute`). A certbot lineage is renewed with the DNS profile
environment it needs: most plugins persist a credentials-file flag in
``renewal/*.conf``, but Route53 has no such flag - boto3 only discovers its
file through an environment variable, which Certbot cannot persist. The timer
therefore invokes each lineage separately and reconstructs only that fixed
environment from the registry's ``source.dns_profile`` binding.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from haprion import cert_issue, certbot_output, exit_codes, file_state, ndes_renew, ui_interface
from haprion.cert_inventory import IMPORT_STORE, LETSENCRYPT_LIVE
from haprion.cert_issue import (
    CERTBOT_TIMEOUT,
    RENEWAL_DIRECTORY,
    IssueError,
    lineage_dns_profile,
    renewal_invocation,
)
from haprion.cert_publish import DEFAULT_LOCK_PATH, Deployer, Installer, PublishError, publish
from haprion.cli import arguments, cert_scep
from haprion.cli.cert_publish import ClusterDeployer, default_deployer, print_summary
from haprion.config import (
    CERTIFICATE_ID,
    DEFAULT_POLICY_PATH,
    ConfigError,
    PathPolicy,
    RuntimeConfig,
    load_policy,
    load_runtime_config,
)
from haprion.envelope import Message, envelope, failure, new_request_id
from haprion.helper_protocol import config_error_code, write_document
from haprion.ndes_state import request_is_pending

ANSWERS_AS = "cert_renew"
#
# Certbot takes one run at a time and refuses the next at once, in these words
# (certbot 5.12.1, `_internal/lock.py`). Nobody is there to try again when the timer or
# an update asks, so this waits: as long as one certbot run may take, once for
# the whole pass.
#
BUSY = "Another instance of Certbot is already running"
BUSY_WAIT = CERTBOT_TIMEOUT
BUSY_PAUSE = 5


@dataclass(frozen=True, slots=True)
class RenewalInvocation:
    lineage: str
    arguments: tuple[str, ...]
    environment: Mapping[str, str]
    redactions: tuple[str, ...] = ()
    timeout: int = CERTBOT_TIMEOUT


@dataclass(frozen=True, slots=True)
class Renewals:
    commands: tuple[RenewalInvocation, ...]
    #
    # (lineage, why) for each lineage whose command could not be built.
    #
    problems: tuple[tuple[str, str], ...]
    #
    # With one_per_method: (lineage, the other lineages its dry run stands
    # for), one entry per command that stands for more than itself.
    #
    stands_for: tuple[tuple[str, tuple[str, ...]], ...] = ()


#
# What of certbot's renewal conf decides which code and which credentials a
# renewal runs with: the ACME server, the plugin, the credentials file a DNS
# plugin reads and the hooks the manual plugin and renew run.
#
_ROUTE_KEYS = ("server", "authenticator")
_ROUTE_SUFFIXES = ("_credentials", "_hook")


def renewal_route(conf: Path) -> tuple[tuple[str, str], ...] | None:
    """What a dry run of the lineage proves, read off its renewal conf.

    The `[renewalparams]` settings that choose the code and the credentials:
    lineages with the same route renew through the same plugin with the same
    secrets. None when the conf cannot be read or names no plugin; such a
    lineage stands for nobody but itself.
    """

    try:
        lines = conf.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    section = ""
    route: list[tuple[str, str]] = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            section = stripped
            continue
        key, separator, value = (part.strip() for part in stripped.partition("="))
        if (
            section == "[renewalparams]"
            and separator
            and (key in _ROUTE_KEYS or key.endswith(_ROUTE_SUFFIXES))
        ):
            route.append((key, value))
    if not any(key == "authenticator" for key, _ in route):
        return None
    return tuple(sorted(route))


def representatives(
    renewals: Renewals, runtime: RuntimeConfig, renewal_directory: Path
) -> Renewals:
    """One dry run per route and DNS profile, the deploy hook in the first only.

    The proof a new certbot environment needs (step 14) is that every plugin
    and every set of credentials still works with it, not that every lineage
    renews: a dry run waits for DNS propagation per lineage, so the gate grew
    with the number of certificates. The first lineage of each group, in name
    order, renews; the others are named as stood for. Problems stay problems.
    """

    groups: dict[object, list[RenewalInvocation]] = {}
    for command in renewals.commands:
        route = renewal_route(renewal_directory / f"{command.lineage}.conf")
        key = (
            ("lineage", command.lineage)
            if route is None
            else (route, lineage_dns_profile(command.lineage, runtime))
        )
        groups.setdefault(key, []).append(command)
    chosen: list[RenewalInvocation] = []
    stands_for: list[tuple[str, tuple[str, ...]]] = []
    for members in groups.values():
        first = members[0]
        if chosen:
            first = replace(
                first,
                arguments=tuple(a for a in first.arguments if a != "--run-deploy-hooks"),
            )
        chosen.append(first)
        if len(members) > 1:
            stands_for.append((first.lineage, tuple(m.lineage for m in members[1:])))
    return Renewals(tuple(chosen), renewals.problems, tuple(stands_for))


def invocations(
    policy: PathPolicy,
    runtime: RuntimeConfig,
    *,
    renewal_directory: Path | None = None,
    binary: str | None = None,
    dry_run: bool = False,
    run_deploy_hooks: bool = False,
    require_secure: bool = True,
    one_per_method: bool = False,
) -> Renewals:
    """Build one bounded renewal command for every on-disk lineage.

    With one_per_method, one command per route and DNS profile instead
    (`representatives`): the upgrade gate's dry run.

    Certbot creates the renewal directory with its first certificate; until
    then there is nothing to renew, as for certbot itself and for the DNS
    profile helper's reading of the same directory (26-10-14).

    A lineage whose command cannot be built - its DNS profile missing or
    unreadable - is a problem of its own and the others are still renewed:
    one stopped the whole pass, NDES included (logic review 26-10-22, L3).
    What every lineage needs, the registry, still stops it.
    """

    renewal_directory = renewal_directory or RENEWAL_DIRECTORY
    try:
        if not file_state.exists(renewal_directory):
            return Renewals((), ())
        if not file_state.is_dir(renewal_directory):
            raise ConfigError(
                f"certbot renewal directory is not a directory: {renewal_directory}",
                exit_code=exit_codes.CONFIG,
            )
        lineages = tuple(sorted(path.stem for path in file_state.glob(renewal_directory, "*.conf")))
    except OSError as exc:
        raise ConfigError(
            f"cannot list certbot renewal configurations: {exc}", exit_code=exit_codes.CONFIG
        ) from exc

    if lineages and runtime.registry is None:
        raise ConfigError("no certificate registry is configured", exit_code=exit_codes.CONFIG)
    commands: list[RenewalInvocation] = []
    problems: list[tuple[str, str]] = []
    for lineage in lineages:
        try:
            built = renewal_invocation(
                lineage,
                policy,
                runtime,
                binary=binary,
                dry_run=dry_run,
                run_deploy_hooks=run_deploy_hooks,
                require_secure=require_secure,
            )
        except IssueError as exc:
            problems.append((lineage, str(exc)))
            continue
        commands.append(
            RenewalInvocation(
                lineage, built.arguments, built.environment, built.redactions, built.timeout
            )
        )
    renewals = Renewals(tuple(commands), tuple(problems))
    if one_per_method:
        return representatives(renewals, runtime, renewal_directory)
    return renewals


class CertbotRuns:
    """The pass's certbot runs, each waiting while another certbot holds the lock."""

    def __init__(self) -> None:
        self._until: float | None = None

    def run(self, invocation: RenewalInvocation) -> tuple[int, str]:
        """Certbot's exit code and what it said, asked again while another one runs."""

        while True:
            completed = subprocess.run(  # noqa: S603 - fixed argv plus validated lineage/path
                invocation.arguments,
                capture_output=True,
                text=True,
                env=dict(invocation.environment),
                timeout=invocation.timeout,
                check=False,
            )
            output = certbot_output.said(completed.stdout, completed.stderr)
            if completed.returncode == 0 or BUSY not in output:
                return completed.returncode, output
            if self._until is None:
                self._until = time.monotonic() + BUSY_WAIT
                print(
                    f"certbot: another certbot is running; waiting up to {BUSY_WAIT // 60} minutes",
                    file=sys.stderr,
                )
            if time.monotonic() >= self._until:
                return completed.returncode, output
            time.sleep(BUSY_PAUSE)


def _scrub(text: str, values: Sequence[str]) -> str:
    for value in sorted(values, key=len, reverse=True):
        text = text.replace(value, "[redacted]")
    return text


def renew_ndes(
    policy: PathPolicy,
    runtime: RuntimeConfig,
    *,
    only: Sequence[str] = (),
    dry_run: bool = False,
    now: datetime | None = None,
    enroll: ndes_renew.Enroller | None = None,
    errors: TextIO = sys.stderr,
    policy_path: Path = DEFAULT_POLICY_PATH,
    live: Path = LETSENCRYPT_LIVE,
    store: Path = IMPORT_STORE,
) -> bool:
    """The NDES pass: renew what is due, or what `only` names. True when anything failed.

    Runs after certbot's pass and independently of it, from the same daily
    timer. Certbot's lineages are certbot's; these are the manager's own
    requests, made again through `cert_scep.enroll` - one code path.
    """

    if policy.ndes is None:
        if only:
            print("ERROR: --ndes-now needs an ndes policy", file=errors)
            return True
        return False
    moment = now or datetime.now(UTC)
    due, problems = ndes_renew.candidates(
        runtime,
        policy,
        now=moment,
        threshold_days=policy.ndes.renew_days,
        only=only,
        live=live,
        store=store,
    )
    for problem in problems:
        if problem.certificate_id in only:
            print(f"ERROR: {problem.certificate_id}: {problem.message}", file=errors)
        else:
            print(f"ndes: {problem.certificate_id}: skipped, {problem.message}", file=errors)
    for candidate in due:
        print(
            f"ndes: {candidate.certificate_id} expires in {candidate.days_left} days; "
            + ("would renew" if dry_run else "renewing"),
            file=errors,
        )
    if dry_run:
        return any(p.certificate_id in only for p in problems)

    def enroll_again(candidate: ndes_renew.Candidate) -> tuple[dict[str, Any], int]:
        #
        # A request the CA is still holding from an earlier pass is resumed,
        # not replaced: asking anew was refused as `already_exists` and the
        # row went from "Renewal pending" to "Renewal failed" the next day
        # (review 2026-09-17, finding 2).
        #
        assert policy.ndes is not None  # noqa: S101 - checked above
        try:
            return cert_scep.enroll(
                certificate_id=candidate.certificate_id,
                profile_id=candidate.profile_id,
                domains=candidate.domains,
                clusters=candidate.clusters,
                receivers=candidate.receivers,
                interface=candidate.interface,
                resume=request_is_pending(policy.ndes.state_root, candidate.certificate_id),
                request_id=new_request_id(),
                policy_path=policy_path,
                deployer=default_deployer(errors),
                #
                # The timer is root outside any sandbox, so the interface
                # certificate (B188) is installed directly, as the certbot
                # hook's `haprion-cert-publish` does.
                #
                installer=ui_interface.install,
                live=live,
                store=store,
            )
        except cert_scep.ScepRefusal as exc:
            return {
                "outcome": "failed",
                "error": {"code": exc.code, "message": str(exc)},
            }, exc.exit_code

    outcomes = ndes_renew.renew(
        due, state_root=policy.ndes.state_root, enroll=enroll or enroll_again, now=moment
    )
    failed = any(p.certificate_id in only for p in problems)
    for outcome in outcomes:
        print(
            f"ndes: {outcome.certificate_id}: {outcome.outcome} {outcome.message}".rstrip(),
            file=errors,
        )
        failed = (
            failed
            or outcome.outcome == "failed"
            or (outcome.outcome == "skipped" and outcome.certificate_id in only)
        )
    return failed


def redistribute(
    policy: PathPolicy,
    *,
    require_secure: bool = True,
    errors: TextIO = sys.stderr,
    live: Path = LETSENCRYPT_LIVE,
    store: Path = IMPORT_STORE,
    lock_path: Path = DEFAULT_LOCK_PATH,
    deployer: Deployer | None = None,
    installer: Installer | None = ui_interface.install,
) -> bool:
    """The distribution pass: publish the whole registry and roll out what is due. True on a failure.

    What `haprion-cert-publish --deploy` does for certbot's hook, run from the
    timer whether or not anything renewed. The hook only runs after a renewal
    that succeeded, so a rollout that failed (a node down, a deploy holding
    the cluster lock) or a hook the certificate lock refused would otherwise
    wait for the next renewal of some certificate. Idempotent: files are
    compared and written only when they differ, and a cluster is rolled out
    only when it was changed or the ledger (`cert_pending`) says an earlier
    run left it unconfirmed - so a day with nothing due asks no node.

    The registry and the clusters are read here, not taken from the start of the
    run: certbot may have worked for minutes, and a *Remove from...* made meanwhile
    must not be put back (26-11-05, EE01).
    """

    try:
        runtime = load_runtime_config(policy, require_secure=require_secure)
    except ConfigError as exc:
        print(f"ERROR: distribution pass: {exc}", file=errors)
        return True
    if runtime.registry is None:
        return False
    rollout = deployer or default_deployer(errors)
    try:
        report = publish(
            runtime,
            policy,
            live=live,
            store=store,
            lock_path=lock_path,
            require_secure=require_secure,
            deployer=rollout,
            installer=installer,
        )
    except PublishError as exc:
        print(f"ERROR: [{exc.code}] distribution pass: {exc}", file=errors)
        return True
    if report.changed_clusters or report.deployments or report.failed or report.warnings:
        print_summary(report, errors)
    #
    # A deploy that found another deploy holding the cluster's lock changed
    # nothing, and the mark stands, so the next pass tries again: said, but not
    # a failure of the timer (26-11-05, EE04). Told by the result document's
    # error code and not by exit 75, which also stands for "no node answered",
    # split brain and an unknown VIP - those stay failures however often they
    # repeat (XX02). A rollout that went wrong is a failure too.
    #
    overlapped = rollout.overlapped if isinstance(rollout, ClusterDeployer) else set()
    waiting = [
        d.cluster
        for d in report.deployments
        if d.exit_code == exit_codes.BLOCKED and d.cluster in overlapped
    ]
    for cluster_id in waiting:
        print(
            f"WARNING: deploy {cluster_id}: another operation holds the cluster, nothing was "
            "changed; the next pass tries again",
            file=errors,
        )
    return bool(report.failed) or any(
        d.exit_code != exit_codes.OK and d.cluster not in waiting for d in report.deployments
    )


def _stopped(args: argparse.Namespace, code: str, message: str, exit_code: int) -> int:
    """Stopped before any pass: why on stderr, and with `--json` as the one document."""

    print(f"ERROR: {message}", file=sys.stderr)
    if args.json:
        write_document(
            sys.stdout,
            failure(
                operation=ANSWERS_AS,
                cluster=None,
                request_id=new_request_id(),
                code=code,
                message=message,
                exit_code=exit_code,
            ),
            exit_code,
        )
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = arguments.ArgumentParser(
        description="Renew every certbot lineage that is due, then every NDES certificate; "
        "what the renewal timer runs. It ends by publishing the registry and rolling out "
        "what is still due, so a rollout that failed is made again."
    )
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument(
        "--json",
        action="store_true",
        help="answer with one JSON document on stdout; the passes' own words stay on stderr",
    )
    parser.add_argument("--certbot", help="certbot binary used by the upgrade gate")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--run-deploy-hooks", action="store_true")
    parser.add_argument(
        "--one-per-method",
        action="store_true",
        help="with --dry-run: renew one lineage per ACME server, plugin and credentials, "
        "the deploy hook once; what proves a new certbot environment",
    )
    parser.add_argument(
        "--ndes-now",
        action="append",
        default=[],
        metavar="ID",
        help="renew this NDES certificate now, whatever its expiry; certbot's pass is skipped",
    )
    parser.add_argument(
        "--acme-now",
        action="append",
        default=[],
        metavar="ID",
        help="renew this certbot certificate now, whatever its expiry (--force-renewal); "
        "the ordinary pass is skipped",
    )
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        return _stopped(args, "not_root", "must run as root; run it with sudo", exit_codes.NOT_ROOT)
    if any(not CERTIFICATE_ID.fullmatch(item) for item in args.acme_now):
        return _stopped(args, "bad_input", "--acme-now takes a certificate ID", exit_codes.USAGE)
    if args.one_per_method and not args.dry_run:
        return _stopped(args, "bad_input", "--one-per-method needs --dry-run", exit_codes.USAGE)
    if args.certbot is not None and not Path(args.certbot).is_absolute():
        return _stopped(args, "bad_input", "--certbot must be an absolute path", exit_codes.USAGE)
    if any(not CERTIFICATE_ID.fullmatch(item) for item in args.ndes_now):
        return _stopped(args, "bad_input", "--ndes-now takes a certificate ID", exit_codes.USAGE)
    try:
        policy = load_policy(args.policy)
        runtime = load_runtime_config(policy)
        renewals = (
            Renewals((), ())
            if args.ndes_now or args.acme_now
            else invocations(
                policy,
                runtime,
                binary=args.certbot,
                dry_run=args.dry_run,
                run_deploy_hooks=args.run_deploy_hooks,
                one_per_method=args.one_per_method,
            )
        )
    except ConfigError as exc:
        return _stopped(args, config_error_code(exc.exit_code), str(exc), exc.exit_code)

    where: list[str] = []
    failed = bool(renewals.problems)
    for lineage, problem in renewals.problems:
        print(f"ERROR: renewal of {lineage!r} could not be prepared: {problem}", file=sys.stderr)
        where.append(f"certbot {lineage}")
    stood_for = dict(renewals.stands_for)
    certbot = CertbotRuns()
    for invocation in renewals.commands:
        if invocation.lineage in stood_for:
            print(
                f"certbot: {invocation.lineage} stands for "
                f"{', '.join(stood_for[invocation.lineage])}",
                file=sys.stderr,
            )
        try:
            returncode, output = certbot.run(invocation)
            if output:
                print(_scrub(output, invocation.redactions), file=sys.stderr)
            failed = failed or returncode != 0
            if returncode != 0:
                where.append(f"certbot {invocation.lineage}")
        except (OSError, subprocess.TimeoutExpired) as exc:
            print(f"ERROR: renewal of {invocation.lineage!r} could not run: {exc}", file=sys.stderr)
            failed = True
            where.append(f"certbot {invocation.lineage}")
    #
    # The forced renewal of one lineage (C9c): the same command as above with
    # `--force-renewal`, through the engine the interface's button uses.
    #
    for certificate_id in args.acme_now:
        if args.dry_run:
            #
            # Like --ndes-now: say what would happen, ask nobody (26-11-05, C02);
            # and look the certificate up as the run does, so a name the run
            # would refuse is not promised (K09).
            #
            try:
                cert_issue.renewal_target(
                    certificate_id, policy, runtime, renewal_directory=RENEWAL_DIRECTORY
                )
            except cert_issue.IssueError as exc:
                print(f"ERROR: [{exc.code}] {certificate_id}: {exc}", file=sys.stderr)
                failed = True
                where.append(f"acme {certificate_id}")
                continue
            print(f"acme: would renew {certificate_id} (forced)", file=sys.stderr)
            continue
        try:
            result = cert_issue.renew(
                certificate_id=certificate_id,
                policy=policy,
                runtime=runtime,
                deployer=default_deployer(sys.stderr),
                installer=ui_interface.install,
            )
        except cert_issue.IssueError as exc:
            print(f"ERROR: [{exc.code}] {certificate_id}: {exc}", file=sys.stderr)
            diagnostics = exc.details.get("diagnostics") if exc.details else None
            if isinstance(diagnostics, str) and diagnostics.strip():
                print(diagnostics.rstrip(), file=sys.stderr)
            failed = True
            where.append(f"acme {certificate_id}")
        else:
            print(
                f"acme: {certificate_id}: renewed in {result.certbot_seconds:.0f}s; "
                f"certificates {len(result.publish.certificates)}, "
                f"failed {len(result.publish.failed)}",
                file=sys.stderr,
            )
            # As the JSON answer carries them (review 26-10-25, 13-06).
            for code, message in result.publish.warnings:
                print(f"WARNING: [{code}] {certificate_id}: {message}", file=sys.stderr)
            #
            # Renewed and not published: why, as the raise said it before the
            # report carried it (26-10-29, C01).
            #
            for entry in result.publish.failed:
                if entry.error:
                    code, message = entry.error
                    print(f"ERROR: [{code}] {certificate_id}: {message}", file=sys.stderr)
            failed = failed or bool(result.publish.failed)
            if result.publish.failed:
                where.append(f"acme {certificate_id}")
    #
    # After certbot, not instead of it: a failure in one pass does not spare
    # the other, and the exit code says whether either had one.
    #
    # The registry is read again: certbot may have worked for minutes, and a *Remove
    # from...* made meanwhile must not be put back by a renewal's old targets
    # (26-11-05, XX03).
    #
    try:
        runtime = load_runtime_config(policy)
    except ConfigError as exc:
        print(f"ERROR: ndes pass: {exc}", file=sys.stderr)
        ndes_failed = True
    else:
        ndes_failed = renew_ndes(
            policy,
            runtime,
            only=tuple(args.ndes_now),
            dry_run=args.dry_run,
            policy_path=args.policy,
        )
    #
    # Last, and only for the ordinary run: a dry run publishes nothing, and the
    # named renewals publish and roll out what they renewed themselves.
    #
    redo_failed = False
    if not (args.dry_run or args.acme_now or args.ndes_now):
        redo_failed = redistribute(policy)
    if ndes_failed:
        where.append("ndes")
    if redo_failed:
        where.append("distribution")
    broken = failed or ndes_failed or redo_failed
    if args.json:
        summary = {"dry_run": args.dry_run, "lineages": len(renewals.commands), "failed": where}
        write_document(
            sys.stdout,
            envelope(
                operation=ANSWERS_AS,
                outcome="failed" if broken else "done",
                cluster=None,
                result=summary,
                error=Message("renewal_failed", f"failed: {', '.join(where) or 'see stderr'}")
                if broken
                else None,
            ),
            exit_codes.FAILED if broken else exit_codes.OK,
        )
    return exit_codes.FAILED if broken else exit_codes.OK


if __name__ == "__main__":
    raise SystemExit(main())
