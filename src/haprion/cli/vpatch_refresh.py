"""haprion-vpatch-refresh: fetch the virtual patches when it is time, and send them to the nodes (B628).

Run as root by `haprion-vpatch-refresh.timer`, beside the blocklists' own
timer: a pass asks each source on Settings for its index, converts and tries a
version that is new, puts the sources together, writes the rules in force for
every cluster, and deploys the clusters whose file changed through
`haprion-cert-deploy`, which sends the rules with the certificates. A cluster
whose deploy did not finish is remembered and deployed again by the next pass.

Usage:
  haprion-vpatch-refresh [--force] [--accept[=<source>]]

  --force   Fetch now, whatever the interval says - also with the feature off.
  --accept  Send the version that was held for being much smaller. Name the
            source, cves or wordpress, when more than one has a version held.

A version with less than half the patches of its source's last one is held and
not sent: the rules in force stay. --accept sends it; the web's Accept on Settings
does the same. A version that cannot be converted, or that stops an ordinary
request, is not sent at all, and there is nothing to accept.

The state the poller shows on Settings is in /var/lib/haprion/virtual-patching/.
"""

from __future__ import annotations

import datetime as dt
import fcntl
import os
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TextIO

from haprion import (
    cert_publish,
    exit_codes,
    settle,
    vpatch_refresh,
    vpatch_rules,
    vpatch_store,
)
from haprion.cli.blocklist_refresh import Deployer, deploy, remember
from haprion.cli.caller import help_asked
from haprion.cli.cert_publish import ClusterDeployer
from haprion.cluster_files import ClusterTarget
from haprion.config import DEFAULT_POLICY_PATH, ConfigError, load_policy, load_runtime_config

LOCK = Path("/run/haprion-vpatch-refresh.lock")
NOTHING_HELD = "no version of the virtual patches is held"
ACCEPT = "--accept"


def _to_accept(asked: str, state: Path) -> tuple[str, str]:
    """The source whose held version is accepted, and when it was held; `LookupError` with why not."""

    held = {}
    for kind in vpatch_store.KINDS:
        held_at = vpatch_store.read_state(vpatch_store.home(kind.id, state)).held_at
        if held_at is not None and asked in ("", kind.id):
            held[kind.id] = held_at
    if not held:
        raise LookupError(NOTHING_HELD + (f" for {asked}" if asked else ""))
    if len(held) > 1:
        raise LookupError(f"{' and '.join(held)} each have a version held; name one: --accept=cves")
    ((source, held_at),) = held.items()
    return source, held_at


def _said(kind: vpatch_store.Kind, seen: vpatch_store.State) -> list[str]:
    """What came of one source, a line for each thing there is to say."""

    lines = []
    if seen.failed_at is not None:
        kept = f"; kept the {seen.patches} patches of {seen.taken_at}" if seen.taken_at else ""
        lines.append(f"{kind.name}: failed: {seen.error}{kept}")
    elif seen.taken_at is not None:
        lines.append(
            f"{kind.name}: {seen.patches} patches, version {seen.version}, taken {seen.taken_at}"
        )
    else:
        lines.append(f"{kind.name}: nothing has been fetched")
    if seen.held_at is not None:
        lines.append(
            f"{kind.name}: held version {seen.held_version} of {seen.held_at}: "
            f"{seen.held_patches} patches, less than half of the {seen.patches} it had "
            f"({ACCEPT}={kind.id} sends it)"
        )
    return lines


def main(
    argv: list[str] | None = None,
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    output_stream: TextIO | None = None,
    error_stream: TextIO | None = None,
    require_secure: bool = True,
    require_root: bool = True,
    settings_path: Path = vpatch_store.SETTINGS,
    state: Path = vpatch_store.STATE,
    lock_path: Path = LOCK,
    deployer: Deployer | None = None,
    fetch: vpatch_rules.Fetch = vpatch_rules.fetch,
    convert: vpatch_rules.Convert = vpatch_rules.convert,
    prepared_by: Callable[[], str] = vpatch_rules.prepared_by,
    now: dt.datetime | None = None,
) -> int:
    argv = sys.argv[1:] if argv is None else argv
    writer: TextIO = output_stream or sys.stdout
    errors: TextIO = error_stream or sys.stderr
    if help_asked(argv):
        writer.write(__doc__ or "")
        return exit_codes.OK
    accepts = [argument for argument in argv if argument.partition("=")[0] == ACCEPT]
    accepted = accepts[0].partition("=")[2] if accepts else ""
    if (
        len(set(argv)) != len(argv)
        or len(accepts) > 1
        or set(argv) - {"--force", *accepts}
        or (accepts and accepts[0] != ACCEPT and accepted not in vpatch_store.KIND)
    ):
        errors.write((__doc__ or "").split("Usage:\n", 1)[1].split("\n\n", 1)[0] + "\n")
        return exit_codes.USAGE

    def refuse(message: str, code: int) -> int:
        errors.write(f"ERROR: {message}\n")
        return code

    if require_root and os.geteuid() != 0:
        return refuse(
            "haprion-vpatch-refresh must run as root; run it with sudo", exit_codes.NOT_ROOT
        )
    try:
        policy = load_policy(policy_path, require_secure=require_secure)
        runtime = load_runtime_config(policy, require_secure=require_secure)
    except ConfigError as exc:
        return refuse(str(exc), exc.exit_code)
    if policy.certificate_root is None or runtime.registry is None:
        return refuse(
            "the virtual patches go to the nodes with the certificates; the runtime policy "
            "names no certificate_root or certificate_registry",
            exit_codes.CONFIG,
        )
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return refuse("another refresh of the virtual patches is running", exit_codes.BLOCKED)
        try:
            state.mkdir(mode=0o755, exist_ok=True)
            if accepts:
                try:
                    source, held_at = _to_accept(accepted, state)
                except LookupError as exc:
                    return refuse(str(exc.args[0]), exit_codes.BLOCKED)
                vpatch_store.request_accept(held_at, vpatch_store.home(source, state))
            targets: list[ClusterTarget] = []
            skipped: dict[str, str] = {}
            for cluster in sorted(runtime.clusters):
                #
                # One cluster's directory that cannot be prepared is that
                # cluster's problem, as for the blocklists.
                #
                try:
                    found = cert_publish.cluster_target(policy.certificate_root, cluster)
                except cert_publish.PublishError as exc:
                    skipped[cluster] = str(exc)
                    continue
                targets.append(
                    ClusterTarget(cluster, found.directory, found.uid, found.gid, found.mode)
                )
            passes: list[vpatch_refresh.Pass] = []
            answers: dict[str, int] = {}
            cluster_deployer = deployer or ClusterDeployer(errors)

            def one_pass() -> None:
                #
                # Settings saved, or a version accepted, while a pass runs is
                # taken by one more (`settle`): systemd drops the request to
                # start a unit that is running.
                #
                result = vpatch_refresh.run(
                    vpatch_store.read_settings(settings_path),
                    targets,
                    now or dt.datetime.now(dt.UTC),
                    fetch=fetch,
                    convert=convert,
                    prepared_by=prepared_by,
                    state_directory=state,
                    force="--force" in argv and not passes,
                    before_change=lambda cluster: remember(state, cluster),
                )
                passes.append(result)
                answers.update(
                    deploy(
                        result.changed,
                        sorted(runtime.clusters),
                        directory=state,
                        deployer=cluster_deployer,
                        skip={**skipped, **result.failed},
                    )
                )

            settle.until_settled(
                lambda: (
                    settle.file_stamp(settings_path),
                    *(
                        settle.file_stamp(
                            vpatch_store.home(kind.id, state) / vpatch_store.ACCEPT_FILE
                        )
                        for kind in vpatch_store.KINDS
                    ),
                ),
                one_pass,
            )
            result = passes[-1]
        except (cert_publish.PublishError, vpatch_store.StoreError, OSError) as exc:
            return refuse(str(exc), exit_codes.FAILED)
    finally:
        os.close(descriptor)

    code = exit_codes.OK
    for source, seen in result.sources.items():
        for line in _said(vpatch_store.KIND[source], seen):
            writer.write(f"{line}\n")
        if seen.failed_at is not None:
            code = exit_codes.PARTIAL
    if result.state.failed_at is not None:
        writer.write(f"not put together: {result.state.error}\n")
        code = exit_codes.PARTIAL
    if result.state.taken_at is not None:
        writer.write(f"in force: {result.state.patches} patches since {result.state.taken_at}\n")
    else:
        writer.write("in force: none\n")
    for cluster, reason in sorted({**skipped, **result.failed}.items()):
        writer.write(f"{cluster}: skipped, {' '.join(reason.split())}\n")
        code = exit_codes.PARTIAL
    for cluster, answer in sorted(answers.items()):
        writer.write(f"deploy {cluster}: {'ok' if answer == 0 else f'exit {answer}'}\n")
        if answer != 0:
            code = exit_codes.FAILED
    return code


if __name__ == "__main__":
    raise SystemExit(main())
