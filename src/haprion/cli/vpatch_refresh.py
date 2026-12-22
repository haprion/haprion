"""haprion-vpatch-refresh: fetch CrowdSec's virtual patches when it is time, and send them to the nodes (B628).

Run as root by `haprion-vpatch-refresh.timer`, beside the blocklists' own
timer: a pass asks the source for its index, converts and tries a version that
is new, writes the rules in force for every cluster, and deploys the clusters
whose file changed through `haprion-cert-deploy`, which sends the rules with the
certificates. A cluster whose deploy did not finish is remembered and deployed
again by the next pass.

Usage:
  haprion-vpatch-refresh [--force] [--accept]

  --force   Fetch now, whatever the interval says - also with the feature off.
  --accept  Send the version that was held for being much smaller.

A version with less than half the patches of the one in force is held and not
sent: the rules in force stay. --accept sends it; the web's Accept on Settings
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
    if len(set(argv)) != len(argv) or set(argv) - {"--force", "--accept"}:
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
            if "--accept" in argv:
                held_at = vpatch_store.read_state(state).held_at
                if held_at is None:
                    return refuse(NOTHING_HELD, exit_codes.BLOCKED)
                vpatch_store.request_accept(held_at, state)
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
                    settle.file_stamp(state / vpatch_store.ACCEPT_FILE),
                ),
                one_pass,
            )
            result = passes[-1]
        except (cert_publish.PublishError, vpatch_store.StoreError, OSError) as exc:
            return refuse(str(exc), exit_codes.FAILED)
    finally:
        os.close(descriptor)

    code = exit_codes.OK
    seen = result.state
    if seen.failed_at is not None:
        kept = f"; kept the {seen.patches} patches of {seen.taken_at}" if seen.taken_at else ""
        writer.write(f"failed: {seen.error}{kept}\n")
        code = exit_codes.PARTIAL
    elif seen.taken_at is not None:
        writer.write(
            f"{seen.patches} patches, version {seen.version}, in force since {seen.taken_at}\n"
        )
    else:
        writer.write("no virtual patches have been fetched\n")
    if seen.held_at is not None:
        writer.write(
            f"held version {seen.held_version} of {seen.held_at}: {seen.held_patches} patches, "
            f"less than half of the {seen.patches} in force (--accept sends it)\n"
        )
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
