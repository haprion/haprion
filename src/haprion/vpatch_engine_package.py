"""The virtual patching engine package a CLI release carries for restored nodes.

As `waf_engine_package`, for the second engine (B628): the node package
depends on both, so a new VM the project's repository is not given to gets
both from the release that restores it.
"""

from __future__ import annotations

from pathlib import Path

from haprion import carried_package
from haprion.carried_package import PackageError, ReleasePackage
from haprion.waf_engine_package import VERSION

__all__ = [
    "PACKAGE",
    "RELEASE_PACKAGE",
    "VERSION",
    "PackageError",
    "ReleasePackage",
    "release_package",
    "verify_package",
]

PACKAGE = "haprion-vpatch-spoa"
RELEASE_PACKAGE = "haprion-vpatch-spoa.deb"
CARRIED = carried_package.Carried(
    package=PACKAGE,
    architecture="amd64",
    contains="usr/sbin/vpatch-spoa",
    version=VERSION,
    release_file=RELEASE_PACKAGE,
    record="vpatch_engine_package",
    max_bytes=64 * 1024 * 1024,
)


def verify_package(deb: Path, expected_sha256: str | None = None) -> tuple[str, str]:
    """The package's version and SHA-256, refused unless it is the virtual patching engine package."""

    return carried_package.verify(CARRIED, deb, expected_sha256)


def release_package(release: Path | None = None) -> ReleasePackage | None:
    """The package the running release carries, verified; None when it carries none."""

    return carried_package.in_release(CARRIED, release)
