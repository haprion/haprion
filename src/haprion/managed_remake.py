"""The managed layer made with what the manager has installed, for every publish that makes it.

A publish of saved changes, a regeneration and a publish of handwritten files
(26-12-24) read the same installed things: the rule set, the nodes' addresses,
the fetched blocklists and the stored path lists. They read them here, so the
three write the same bytes for the same configuration.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from haprion import crs, geo, held_ports, path_lists, peers
from haprion.cert_inventory import coverage_for
from haprion.certificates import CertificateError, blocklist_names
from haprion.config import Cluster, ConfigError, PathPolicy
from haprion.held_ports import HeldPorts
from haprion.managed_network import location as network_location
from haprion.managed_publish import MANAGED_PREFIX, managed_files
from haprion.release_layout import LayoutError, build_node_artifact


class CannotRemake(Exception):
    """The generated configuration cannot be made for these files; the message says why."""


def layer(
    policy: PathPolicy,
    cluster: Cluster,
    base_files: Mapping[str, bytes],
    *,
    network_document: bytes,
    country_reader: geo.CountryReader,
    certificate_sans: Mapping[str, Sequence[str]] | None,
    certificate_keys: Mapping[str, str] | None,
    held: HeldPorts,
    objects: Mapping[str, bytes | None] | None = None,
    settings_document: bytes | None = None,
    allow_certificate_mismatch: bool = False,
) -> dict[str, bytes]:
    """`managed_files` with the installed rule set, addresses, blocklists and path lists."""

    return managed_files(
        base_files,
        network_document=network_document,
        cluster=cluster,
        objects=objects or {},
        certificate_sans=certificate_sans,
        certificate_keys=certificate_keys,
        country_reader=country_reader,
        rule_set=crs.installed,
        allow_certificate_mismatch=allow_certificate_mismatch,
        settings_document=settings_document,
        node_addresses=lambda: peers.addresses(cluster),
        held_ports=held.held,
        blocklists=blocklist_names(policy.certificate_directory(cluster.cluster_id)),
        path_list_reader=path_lists.store_reader(),
    )


def with_layer(files: Mapping[str, bytes], managed: Mapping[str, bytes]) -> dict[str, bytes]:
    """The tree `files` with its managed layer replaced by `managed`."""

    kept = {path: content for path, content in files.items() if not path.startswith(MANAGED_PREFIX)}
    return {**kept, **managed}


def made_again(
    policy: PathPolicy, cluster: Cluster, files: Mapping[str, bytes]
) -> dict[str, bytes] | None:
    """The managed layer of `files` made again with nothing in it changed; None when it is current.

    None as well for a cluster without a network document: it is written by
    hand, and has no generated configuration to make.

    Held to what a regeneration's publish is held to - the certificates'
    coverage and the ports the nodes hold - only when the nodes' files would
    change, as the regeneration's reading is: those questions refuse and never
    change a byte, so asking them of a layer that stays as it is could only
    refuse it (`regeneration.regenerate`). Raises `CannotRemake`.
    """

    network = files.get(network_location())
    if network is None:
        return None

    def made(
        sans: Mapping[str, Sequence[str]] | None,
        keys: Mapping[str, str] | None,
        held: HeldPorts,
    ) -> dict[str, bytes]:
        #
        # The countries' networks are the version's own, as the reading and a
        # revert have them: the database is replaced every day.
        #
        return layer(
            policy,
            cluster,
            files,
            network_document=network,
            country_reader=geo.tree_reader(files, geo.location_database()),
            certificate_sans=sans,
            certificate_keys=keys,
            held=held,
        )

    try:
        managed = made(None, None, HeldPorts())
        current = {path: data for path, data in files.items() if path.startswith(MANAGED_PREFIX)}
        if managed == current:
            return None
        if build_node_artifact(with_layer(files, managed)) != build_node_artifact(files):
            coverage = coverage_for(policy, cluster)
            managed = made(
                None if coverage is None else coverage.names,
                None if coverage is None else coverage.keys,
                held_ports.read(policy, cluster),
            )
    except (ConfigError, CertificateError, LayoutError, path_lists.PathListError) as exc:
        raise CannotRemake(str(exc)) from exc
    return managed


__all__ = ["CannotRemake", "layer", "made_again", "with_layer"]
