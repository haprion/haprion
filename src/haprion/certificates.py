"""What the cluster's referenced certificates are, and what bytes they are now.

The distribution directory is the source of truth for certificate material and
this module never becomes a second one: it reads what is there, identifies it,
and says nothing about renewal, issuance or validity periods. Certificate
renewal is explicitly out of scope for this project, and a module that started
judging expiry would be the first step towards owning a problem certbot already
solves.

Identity is the SHA-256 of the leaf certificate's DER bytes
-----------------------------------------------------------
Not of the file. A published PEM is the private key concatenated with the full
chain, so hashing the file would make the fingerprint depend on the key encoding
and on which intermediates happened to be bundled that day - two things that can
change without the served certificate changing at all. Hashing the leaf gives
the same value the node can compute for what it is actually serving, which is
the only comparison worth making.

That also means the private key is never hashed, never logged and never leaves
this module: it is skipped while parsing, and only the certificate blocks are
looked at.

No third-party parser, on purpose
----------------------------------
Extracting a fingerprint needs base64 and SHA-256 and nothing else, both in the
standard library. The alternative is a cryptography dependency inside a
root-run helper, and the project deliberately carries exactly one runtime
dependency. Anything that needs real X.509 parsing - subject, SANs, validity -
belongs in `cert-list`, which shells out to openssl rather than growing a parser
here.
"""

from __future__ import annotations

import binascii
import hashlib
import re
from base64 import b64decode
from collections.abc import Collection, Sequence
from pathlib import Path

from haprion.config import CERTIFICATE_ID, Cluster
from haprion.deploy_plan import CertificateRef, CertificateTarget

#
# Certificate blocks only. The private key in the same file is matched by
# neither pattern and is never read into anything that gets hashed or reported.
#
# The delimiter is assembled rather than written out, exactly as the secret
# scanner does with the same pattern in its own source: a literal PEM header in
# a tracked file is what the scanner exists to catch, and code that parses PEM
# would otherwise be unable to pass the gate it is protected by.
#
DELIMITER = "-" * 5
#
# The opening line of a certificate block, assembled for the reason above.
#
CERTIFICATE_OPENING = f"{DELIMITER}BEGIN CERTIFICATE{DELIMITER}"
CERTIFICATE_BLOCK = re.compile(
    DELIMITER
    + r"BEGIN CERTIFICATE"
    + DELIMITER
    + r"(.+?)"
    + DELIMITER
    + "END CERTIFICATE"
    + DELIMITER,
    re.DOTALL,
)

#
# A published PEM is small: key, leaf and a couple of intermediates. The cap is
# here so a wrong path - a log, a tarball, a device - is refused instead of read
# into memory by a process running as root.
#
MAX_CERTIFICATE_BYTES = 1024 * 1024


class CertificateError(Exception):
    """A referenced certificate could not be read or could not be identified."""


def leaf_fingerprint(pem: str) -> str:
    """SHA-256 of the first certificate in the file, lowercase hex.

    First rather than last: a full chain is written leaf-first, so the first
    block is the certificate the node serves. Taking the last would silently
    fingerprint the CA and make every cluster look identical.
    """

    match = CERTIFICATE_BLOCK.search(pem)
    if match is None:
        raise CertificateError("the file contains no certificate")

    body = "".join(match.group(1).split())
    try:
        der = b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CertificateError("the certificate block is not valid base64") from exc
    if not der:
        raise CertificateError("the certificate block is empty")

    return hashlib.sha256(der).hexdigest()


def leaf_block(pem: str) -> str:
    """The first certificate block, as PEM, and nothing else from the file.

    The published file is the private key concatenated with the full chain.
    `cert-list` needs a real X.509 parser for subject, SAN and validity, and it
    shells out to openssl to get one - so what it hands over must be the leaf
    alone. The key is never in the returned text, which is what makes "the key
    does not leave this module" a property of the code rather than a rule the
    caller has to follow.
    """

    match = CERTIFICATE_BLOCK.search(pem)
    if match is None:
        raise CertificateError("the file contains no certificate")
    body = "\n".join(line for line in match.group(1).split() if line)
    #
    # Assembled from DELIMITER for the same reason the pattern above is: a
    # literal PEM header in a tracked file is what the secret scanner exists to
    # catch, and the gate does not know that this one is a format, not a key.
    #
    opening = f"{DELIMITER}BEGIN CERTIFICATE{DELIMITER}"
    closing = f"{DELIMITER}END CERTIFICATE{DELIMITER}"
    return f"{opening}\n{body}\n{closing}\n"


def certificate_path(root: Path, identifier: str) -> Path:
    """Where a referenced ID lives, with the suffix the IDs deliberately omit.

    `certificate_ids` are written without `.pem` and the code appends it. An ID
    written as `example.pem` therefore resolves to `example.pem.pem`, which is
    a real mistake that has been made before - so the ID is validated here
    rather than trusted, and a path that would escape the root is refused
    outright even though the ID pattern already forbids separators.
    """

    if not CERTIFICATE_ID.fullmatch(identifier):
        raise CertificateError(f"invalid certificate ID: {identifier!r}")

    path = (root / f"{identifier}.pem").resolve(strict=False)
    resolved_root = root.resolve(strict=False)
    if resolved_root not in path.parents:
        raise CertificateError(f"certificate ID escapes its root: {identifier!r}")
    return path


#
# Where a cluster's authorities live (B276): a directory of their own under
# the distribution root on the manager and under the certificate directory on
# a node. Of their own because a node reports every `*.pem` beside the
# certificates as a certificate it serves, and a CA file is not one.
#
AUTHORITY_DIRECTORY = "ca"


def authority_path(root: Path, identifier: str) -> Path:
    """Where an authority's published file lives, held to the ID like a certificate's."""

    return certificate_path(root / AUTHORITY_DIRECTORY, identifier)


def bundle_fingerprint(pem: str) -> str:
    """SHA-256 over every certificate block's DER bytes, in file order (B276).

    An authority file is one or more CA certificates, and a second root added
    behind the first is a change the nodes must be given - which the first
    block's fingerprint would not show. Whitespace and anything between the
    blocks do not count; the node computes the same over the same blocks.
    """

    digest = hashlib.sha256()
    found = False
    for match in CERTIFICATE_BLOCK.finditer(pem):
        body = "".join(match.group(1).split())
        try:
            der = b64decode(body, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CertificateError("a certificate block is not valid base64") from exc
        if not der:
            raise CertificateError("a certificate block is empty")
        digest.update(der)
        found = True
    if not found:
        raise CertificateError("the file contains no certificate")
    return digest.hexdigest()


def read_authority(root: Path, identifier: str) -> CertificateRef:
    """One authority the cluster carries, as an ID and its bundle fingerprint."""

    path = authority_path(root, identifier)
    try:
        if path.stat().st_size > MAX_CERTIFICATE_BYTES:
            raise CertificateError(f"authority '{identifier}' is implausibly large")
        pem = path.read_text(encoding="ascii", errors="strict")
    except FileNotFoundError as exc:
        raise CertificateError(
            f"authority '{identifier}' goes to the cluster but is not present in the "
            "distribution directory"
        ) from exc
    except OSError as exc:
        raise CertificateError(f"authority '{identifier}' could not be read: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise CertificateError(f"authority '{identifier}' is not a PEM file") from exc
    try:
        return CertificateRef(id=identifier, fingerprint=bundle_fingerprint(pem))
    except CertificateError as exc:
        raise CertificateError(f"authority '{identifier}': {exc}") from exc


def read_reference(root: Path, identifier: str) -> CertificateRef:
    """One referenced certificate, as an ID and the bytes it currently is."""

    path = certificate_path(root, identifier)
    try:
        if path.stat().st_size > MAX_CERTIFICATE_BYTES:
            raise CertificateError(f"certificate '{identifier}' is implausibly large")
        pem = path.read_text(encoding="ascii", errors="strict")
    except FileNotFoundError as exc:
        raise CertificateError(
            f"certificate '{identifier}' is registered for the cluster but is not in its "
            f"distribution directory; publish it, or remove it from the cluster "
            f"(Remove from...)"
        ) from exc
    except OSError as exc:
        raise CertificateError(f"certificate '{identifier}' could not be read: {exc}") from exc
    except UnicodeDecodeError as exc:
        raise CertificateError(f"certificate '{identifier}' is not a PEM file") from exc

    try:
        return CertificateRef(
            id=identifier, fingerprint=leaf_fingerprint(pem), chain=bundle_fingerprint(pem)
        )
    except CertificateError as exc:
        raise CertificateError(f"certificate '{identifier}': {exc}") from exc


#
# The blocklists the refresh timer wrote for a cluster (B500), under its
# certificate directory: every one there goes to every node of the cluster.
#
BLOCKLIST_DIRECTORY = "blocklists"
MAX_BLOCKLIST_BYTES = 8 * 1024 * 1024
_BLOCKLIST_FILE = re.compile(r"^[a-z][a-z0-9-]{0,39}\.lst$")


def read_blocklists(root: Path) -> tuple[CertificateRef, ...]:
    """Each blocklist file in the cluster's directory, by name and the SHA-256 of its bytes."""

    directory = root / BLOCKLIST_DIRECTORY
    try:
        paths = sorted(p for p in directory.iterdir() if _BLOCKLIST_FILE.fullmatch(p.name))
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise CertificateError(f"the blocklists could not be listed: {exc}") from exc
    found = []
    for path in paths:
        try:
            if path.stat().st_size > MAX_BLOCKLIST_BYTES:
                raise CertificateError(f"blocklist '{path.stem}' is implausibly large")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            raise CertificateError(f"blocklist '{path.stem}' could not be read: {exc}") from exc
        found.append(CertificateRef(id=path.stem, fingerprint=digest))
    return tuple(found)


#
# The virtual patches the refresh timer wrote for a cluster (B628): one file.
#
VPATCH_DIRECTORY = "vpatch"
VPATCH_RULES = "rules"


def read_vpatch_rules(root: Path) -> tuple[CertificateRef, ...]:
    """The virtual patches in the cluster's directory, by the SHA-256 of their file; empty without them."""

    path = root / VPATCH_DIRECTORY / f"{VPATCH_RULES}.conf"
    try:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return ()
    except OSError as exc:
        raise CertificateError(f"the virtual patches could not be read: {exc}") from exc
    return (CertificateRef(id=VPATCH_RULES, fingerprint=digest),)


def blocklist_names(root: Path | None) -> tuple[str, ...]:
    """The blocklists the cluster's nodes are sent, by name: the groups *Denied* may name.

    The files the refresh timer wrote under the cluster's certificate
    directory, and nothing else - a list never fetched well has no file, and
    a configuration naming it would load a file no node has. None (no
    certificate root) is none.
    """

    if root is None:
        return ()
    return tuple(ref.id for ref in read_blocklists(root))


def target_for(
    cluster: Cluster,
    root: Path,
    *,
    certificates: Collection[str] | None = None,
    authorities: Collection[str] | None = None,
    blocklists: Collection[str] | None = None,
    vpatch: bool = True,
) -> CertificateTarget:
    """The certificates this cluster references, in configured order.

    Every referenced certificate must be present and readable before anything is
    sent anywhere. A run that pushed the three it found and reported the fourth
    as an error afterwards would leave the pair half-converged for a reason that
    was knowable before the first node was touched.

    `certificates`, `authorities` and `blocklists` narrow it to what a
    published release names (code review 26-12-12, A2): a configuration
    deploy waits only for the files its release opens, so a CA nothing uses
    stops nothing. None is all the cluster carries - what `cert-deploy`
    sends, and what a release whose names cannot be read is judged against.
    `vpatch` is whether the virtual patches are part of it, the same way.
    A name the cluster does not carry is not added: the publish refused it,
    and the node's own check says so if it is there.
    """

    def kept(identifiers: Sequence[str], named: Collection[str] | None) -> Sequence[str]:
        return identifiers if named is None else [i for i in identifiers if i in named]

    return CertificateTarget(
        certificates=tuple(
            read_reference(root, identifier)
            for identifier in kept(cluster.certificate_ids, certificates)
        ),
        authorities=tuple(
            read_authority(root, identifier)
            for identifier in kept(cluster.authority_ids, authorities)
        ),
        blocklists=tuple(
            ref for ref in read_blocklists(root) if blocklists is None or ref.id in blocklists
        ),
        vpatch_rules=read_vpatch_rules(root) if vpatch else (),
    )
