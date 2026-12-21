"""``haprion-network apply`` - the network description from a file (Fas 23, B293).

The terminal's way to what *Network* saves: the VIPs, the source addresses and
the groups as one document, `managed/network.yaml`, in the form the interface
stores (`haprion-network -c <cluster> --json` carries it as `document`). The
stored description is read first and the file is published only where it
differs, as one version against the head just read; the same file again
changes nothing. A cluster whose tables come from its own definition rather
than the repository has no description to change, here as in the interface.

    haprion-network apply -c <cluster> <file> [--check] [-m <comment>]
                          [--allow-certificate-mismatch] [--json]
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from haprion import address_ranges, exit_codes, safe_yaml
from haprion.cli import arguments, changes_publish
from haprion.cli.apply_common import (
    Refused,
    RunHelper,
    RunPublish,
    answer_of,
    diff,
    envelope,
    unreadable,
)
from haprion.cli.cluster_settings import run_publish_helper
from haprion.config import ConfigError
from haprion.envelope import new_request_id
from haprion.helper_protocol import write_document
from haprion.managed_network import MAX_NETWORK_BYTES, dump_document, load_document, location
from haprion.release_install import DEPLOYMENT_REQUIRED_AFTER_INSTALL

OPERATION = "network_apply"
COMMENT = "From the terminal: the network"


def _parser() -> argparse.ArgumentParser:
    parser = arguments.ArgumentParser(prog="haprion-network apply")
    parser.add_argument("-c", "--cluster", required=True)
    parser.add_argument("file")
    parser.add_argument(
        "--check", action="store_true", help="say what would change; change nothing"
    )
    parser.add_argument("-m", "--comment", default="")
    parser.add_argument("--allow-certificate-mismatch", action="store_true")
    parser.add_argument("--json", action="store_true")
    return parser


def read_file(path: Path) -> str:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise unreadable(path, exc) from exc
    if len(data) > MAX_NETWORK_BYTES:
        raise Refused("too_long", f"{path}: larger than {MAX_NETWORK_BYTES} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refused("network_invalid", f"{path}: {safe_yaml.failure(exc)}") from exc


def main(
    argv: list[str],
    *,
    run_helper: RunHelper,
    run_publish: RunPublish = run_publish_helper,
    stream_out: TextIO | None = None,
    stream_err: TextIO | None = None,
) -> int:
    writer: TextIO = stream_out or sys.stdout
    errors: TextIO = stream_err or sys.stderr
    args = _parser().parse_args(argv)
    cluster = str(args.cluster)
    path = Path(args.file)
    found: str | None = None  # the document names a cluster once it is found (W10)
    try:
        wanted = read_file(path)
        reading = answer_of(run_helper(cluster, new_request_id()), "network")
        found = cluster
        if reading.get("origin") != "repository":
            raise Refused(
                "network_not_managed",
                f"{cluster}'s network comes from its cluster definition, not the repository; "
                "there is no description to change",
            )
        ownership = reading.get("ownership_vip")
        head = reading.get("head")
        if not isinstance(ownership, str) or not isinstance(head, str):
            raise Refused(
                "dependency_unavailable",
                "the network helper returned no head",
                exit_codes.UNAVAILABLE,
            )
        current = reading.get("document")
        if not isinstance(current, str):
            raise Refused(
                "dependency_unavailable",
                "the network helper does not report the document; is the CLI release current?",
                exit_codes.UNAVAILABLE,
            )
        #
        # Read as the publish will read it, so a mistake is named by the file
        # before anything is asked of the manager.
        #
        # Compared as networks and not as text: the page stores what it sends as
        # JSON and the publish stores the canonical YAML, so the same network
        # written another way is no change (K10). A file that is not the stored
        # text is held to the rules for what is written whichever it turns out;
        # one equal to it is read as the stored one is.
        #
        try:
            if wanted != current:
                with address_ranges.writing():
                    read = load_document(
                        wanted.encode("utf-8"), ownership_vip=ownership, location=str(path)
                    )
            else:
                read = load_document(
                    wanted.encode("utf-8"), ownership_vip=ownership, location=str(path)
                )
        except ConfigError as exc:
            raise Refused("network_invalid", str(exc)) from exc
        try:
            stored = dump_document(
                load_document(current.encode("utf-8"), ownership_vip=ownership, location=location())
            )
        except ConfigError:
            stored = None
        changed = stored != dump_document(read)
        versions: list[Mapping[str, Any]] = []
        if changed:
            #
            # A check asks the publish everything and writes nothing (K05).
            #
            request = changes_publish.build_request(
                cluster,
                new_request_id(),
                expected_head=head,
                comment=args.comment or COMMENT,
                network=wanted,
                allow_certificate_mismatch=args.allow_certificate_mismatch,
                check=args.check,
            )
            answered = answer_of(
                run_publish(request), changes_publish.OPERATION, changes=True, check=args.check
            )
            versions = [] if args.check else [answered]
    except Refused as refused:
        if args.json:
            write_document(writer, envelope(OPERATION, found, None, refused), refused.exit_code)
        else:
            errors.write(refused.report())
        return refused.exit_code
    published = [v for v in versions if v.get("changed")]
    summary = {
        "changed": changed and (args.check or bool(published)),
        "check": args.check,
        "versions": [
            {"version": v.get("version"), "hash": v.get("hash"), "changed": v.get("changed")}
            for v in versions
        ],
        "deployment_required": DEPLOYMENT_REQUIRED_AFTER_INSTALL and bool(published),
    }
    if args.json:
        return write_document(writer, envelope(OPERATION, cluster, summary, None), 0)
    if not changed:
        writer.write(f"{cluster}: the network is as the file says; nothing to change.\n")
        return 0
    writer.write(f"{'Would change' if args.check else 'Changed'} {location()}\n")
    writer.write(diff(location(), current, wanted))
    for version in summary["versions"]:
        writer.write(f"Published version {version['version']} of {cluster}.\n")
    if summary["deployment_required"]:
        writer.write(f"Deploy it with: haprion-deploy -c {cluster}\n")
    return 0
