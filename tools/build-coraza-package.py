#!/usr/bin/env python3
"""Build the WAF engine and rule set packages from pinned upstream sources.

Three Debian packages, one tool (B229):

    coraza  haprion-coraza-spoa  the Coraza SPOA engine, built from source
                                         with a pinned Go; installed on the manager
                                         (validation only) and on every node
    vpatch  haprion-vpatch-spoa  the Hub rule engine and converter
    crs     haprion-crs          the OWASP Core Rule Set files, and the rule
                                         set's official exclusion plugins for three
                                         applications; installed on the manager only -
                                         releases carry the rules to the nodes
                                         (managed/waf)

Every input is pinned by SHA-256 below, the Go toolchain by version, and the Go
modules by go.sum. The same inputs give the same package bytes:
file times are clamped to the newest time in the source archive, owners are
root, and the Go build drops paths and build IDs. Build twice and compare.

Before the engine is built, govulncheck (pinned by version) reads the source
against the Go vulnerability database as it stands that day, and the build is
refused if the engine can reach a known vulnerability in its modules or in the
pinned Go's standard library. Then upstream's own tests run with the pinned Go -
the engine's, the rule engine's (Coraza) and the SPOE library's - and a failure
refuses the build: upstream tests its code with its Go, and ours is another.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from haprion import file_state
from haprion.debian_package import package, write  # the path above comes first

#
# Each package counts its own revision: it moves when our part of the package
# changes (the unit, the build), not when the other package does.
#
CORAZA_REVISION = "4"
VPATCH_REVISION = "1"
VPATCH = Path(__file__).resolve().parent / "vpatch-engine"
CRS_REVISION = "2"
GO_VERSION = "go1.27.5"
GOVULNCHECK_VERSION = "v1.11.0"
MAX_SOURCE_BYTES = 64 * 1024 * 1024
DIGEST = re.compile(r"[0-9a-f]{64}")
UNIT = "coraza-spoa.service"
#
# What the unit's start check runs besides Essential tools (WAIT_LISTENING);
# systemd, which runs the unit, is on every machine the package is for.
#
DEPENDS = "mawk | awk"
#
# The engine logs one JSON line per matched rule, and a line carries the
# matched value whole - as long as the request field it came from. rsyslog
# cuts at 8 KiB and the default journal splits at 48 KiB, so the engine logs
# into a journal of its own, with lines long enough for any field it can be
# handed and the traffic log's retention. Measured on a node (26-10-03): a
# 150 000 character line arrives whole, and nothing reaches rsyslog.
#
# The virtual patching engine logs into the same one (B628): one reader, one
# position and one permission serve both, and its transaction IDs say whose a
# line is (`<object>.v.<uuid>`).
#
JOURNAL_NAMESPACE = "haprion-waf"
JOURNAL_CONF = f"""\
# Installed by haprion-coraza-spoa. Override in
# /etc/systemd/journald@{JOURNAL_NAMESPACE}.conf.d/ rather than editing this file.
[Journal]
Storage=persistent
LineMax=256K
MaxRetentionSec=14day
SystemMaxUse=512M
"""
#
# The engine compiles every object's rules before it opens its port: about a
# tenth of a second for one object and three tenths for twenty (measured on
# two cores, 26-10-03). Started as `simple`, systemd would call it up the moment
# the process exists, and HAProxy - ordered after it - would take requests the
# engine cannot yet answer. This holds the start until the port listens. It
# reads /proc/net, so it needs nothing the sandbox does not already give.
#
WAIT_LISTENING = """\
#!/bin/sh
#
# wait-listening CONFIG [SECONDS]: return once something listens on the TCP
# port of CONFIG's `bind:` line, or fail after SECONDS (default 60).
#
set -eu
config="$1"
limit="${2:-60}"
port="$(sed -n 's/^bind:[[:space:]]*[^[:space:]]*:\\([0-9][0-9]*\\)[[:space:]]*$/\\1/p' "$config" | head -n 1)"
if [ -z "$port" ]; then
    echo "no bind port in $config" >&2
    exit 1
fi
hex="$(printf '%04X' "$port")"
# A kernel booted with ipv6.disable=1 has no tcp6, and awk stops at the first
# file it cannot open - a node with IPv6 off never saw the engine listen
# (26-10-03). Read only the tables there are.
tables=""
for table in /proc/net/tcp /proc/net/tcp6; do
    [ -r "$table" ] && tables="$tables $table"
done
if [ -z "$tables" ]; then
    echo "no socket table to read under /proc/net" >&2
    exit 1
fi
tries=$((limit * 10))
while [ "$tries" -gt 0 ]; do
    # shellcheck disable=SC2086 # the table list splits on purpose
    if awk -v want=":$hex" '$4 == "0A" && substr($2, length($2) - 4) == want { found = 1 }
                            END { exit !found }' $tables 2>/dev/null; then
        exit 0
    fi
    sleep 0.1
    tries=$((tries - 1))
done
echo "the engine did not listen on port $port within $limit seconds" >&2
exit 1
"""


@dataclass(frozen=True)
class Source:
    file: str
    sha256: str
    top: str
    version: str
    url: str


#
# Release v0.9.1 at the commit its tag names, by commit so a
# moved tag changes nothing. Proposed by tools/upstream-watch (B337).
#
CORAZA = Source(
    file="coraza-spoa-c9b34f409e04cfb60219602bd1ad711afd15eaa3.tar.gz",
    sha256="c577361c8d46d784b7836796ac043f153ff4ba660097884f79e6658b86fe1722",
    top="coraza-spoa-c9b34f409e04cfb60219602bd1ad711afd15eaa3",
    version="0.9.1",
    url="https://github.com/corazawaf/coraza-spoa/archive/c9b34f409e04cfb60219602bd1ad711afd15eaa3.tar.gz",
)
CROWDSEC = Source(
    file="crowdsec-8a7a177463d6e2a4505eed6e83a624c68319edd7.tar.gz",
    sha256="e87d849920a3e17d99270e86fd6236851b249fbf2dffeded24970545f70a8d17",
    top="crowdsec-8a7a177463d6e2a4505eed6e83a624c68319edd7",
    version="1.8.3",
    url="https://github.com/crowdsecurity/crowdsec/archive/8a7a177463d6e2a4505eed6e83a624c68319edd7.tar.gz",
)
#
# The LTS line (B227). The minimal archive is signed by the CRS release key,
# fingerprint 3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72, which is in
# keys/upstream/; tools/upstream-watch checks the signature before it proposes
# a digest here (B337).
#
CRS = Source(
    file="coreruleset-4.25.2-minimal.tar.gz",
    sha256="a2d4b2a5bb4f397f7e40d4e22d0346350706a5f17c1cfefc09e8b9740e00d87e",
    top="coreruleset-4.25.2",
    version="4.25.2",
    url="https://github.com/coreruleset/coreruleset/releases/download/v4.25.2/"
    "coreruleset-4.25.2-minimal.tar.gz",
)
#
# The rule set's official exclusion plugins for an application (B569, B573),
# each its own repository and release. The releases are not signed, so each is
# pinned by the commit its tag names, as the engine is. Only those whose own
# regression tests run through the engine here (tools/crs-regression); the
# registry's others have none to run (26-12-10). Proposed by tools/upstream-watch.
#
NEXTCLOUD_PLUGIN = Source(
    file="nextcloud-rule-exclusions-plugin-7a61167690fd69af95b64e34d39c8737f4ddca96.tar.gz",
    sha256="12b0c04c85c0bfffad1f256ab66f692b50dea210e79dc7d16345d3367289b5fe",
    top="nextcloud-rule-exclusions-plugin-7a61167690fd69af95b64e34d39c8737f4ddca96",
    version="1.8.1",
    url="https://github.com/coreruleset/nextcloud-rule-exclusions-plugin/archive/"
    "7a61167690fd69af95b64e34d39c8737f4ddca96.tar.gz",
)
PHPMYADMIN_PLUGIN = Source(
    file="phpmyadmin-rule-exclusions-plugin-6629e888b9f9fee9ae8288a335233e2f37a5c0a5.tar.gz",
    sha256="a8de682a5bac8514aab1e2b805e51bc228073b5575f79370a23c807ae847a9e1",
    top="phpmyadmin-rule-exclusions-plugin-6629e888b9f9fee9ae8288a335233e2f37a5c0a5",
    version="1.1.0",
    url="https://github.com/coreruleset/phpmyadmin-rule-exclusions-plugin/archive/"
    "6629e888b9f9fee9ae8288a335233e2f37a5c0a5.tar.gz",
)
WORDPRESS_PLUGIN = Source(
    file="wordpress-rule-exclusions-plugin-161bb90bb0d543f805fc6cd966a7c53a2e5b08de.tar.gz",
    sha256="a4e231ed760b119fb21d0afd3f669260c1d6cd7fa93fd501d2ededfce1595e2a",
    top="wordpress-rule-exclusions-plugin-161bb90bb0d543f805fc6cd966a7c53a2e5b08de",
    version="1.2.0",
    url="https://github.com/coreruleset/wordpress-rule-exclusions-plugin/archive/"
    "161bb90bb0d543f805fc6cd966a7c53a2e5b08de.tar.gz",
)
#
# By the name an object chooses (`waf.application`), which is also the plugin's
# file prefix: `<name>-rule-exclusions-config.conf` and so on.
#
PLUGINS = {
    "nextcloud": NEXTCLOUD_PLUGIN,
    "phpmyadmin": PHPMYADMIN_PLUGIN,
    "wordpress": WORDPRESS_PLUGIN,
}
PLUGIN_PARTS = ("config", "before", "after")
PLUGIN_REQUIRED = ("config", "before")


#
# The engine reads a configuration only a release provides, so the unit stays
# inert until one does; the node's deploy script enables and disables it with
# the release (B230). DynamicUser gives the process an account systemd creates
# at start and forgets at stop - nothing to add, nothing to clean up.
#
#
# The engine's memory is held to a share of the node's, not to a fixed size:
# systemd takes a percentage of the memory the kernel sees when it loads the
# unit, so a node given more memory and restarted gives the engine more too.
# Above MemoryHigh the engine is slowed and made
# to give memory back; at MemoryMax it is killed and restarted, and each
# object's on-engine-error setting decides what its traffic gets meanwhile
# (B240, 26-10-03). Measured: 35-52 MB for one object on a 1 GB node, 122 MB
# for twenty.
#
def unit_file(engine: str, namespace: str, high: int, maximum: int) -> str:
    return f"""\
[Unit]
Description=Coraza SPOA web application firewall engine for HAProxy
Documentation=https://github.com/corazawaf/coraza-spoa
After=network.target
Before=haproxy.service
ConditionPathExists=/etc/haproxy/waf/{engine}.yaml

[Service]
Type=simple
ExecStart=/usr/sbin/{engine}-spoa -config /etc/haproxy/waf/{engine}.yaml
ExecStartPost=/usr/lib/haprion-{engine}-spoa/wait-listening /etc/haproxy/waf/{engine}.yaml
ExecReload=/bin/kill -HUP $MAINPID
TimeoutStartSec=90
LogNamespace={namespace}
Restart=on-failure
RestartSec=2s
DynamicUser=yes
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
MemoryHigh={high}%
MemoryMax={maximum}%

[Install]
WantedBy=multi-user.target
"""


UNIT_FILE = unit_file("coraza", JOURNAL_NAMESPACE, 30, 40)

#
# An upgrade replaces the binary under a running engine, which keeps the old
# one until restarted: try-restart restarts it only if it runs. Removal stops
# it; what HAProxy then does is a block-mode object's on_engine_error (B232).
#
POSTINST = f"""\
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    if [ "$1" = configure ] && [ -n "$2" ]; then
        systemctl try-restart {UNIT}
    fi
fi
"""
PRERM = f"""\
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && [ "$1" = remove ]; then
    systemctl disable --now {UNIT} || true
fi
"""
POSTRM = """\
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
"""


def verified(directory: Path, source: Source) -> Path:
    """The source archive, refused unless its bytes are the pinned ones."""
    path = directory / source.file
    if DIGEST.fullmatch(source.sha256) is None:
        raise ValueError("invalid pinned digest")
    if path.stat().st_size > MAX_SOURCE_BYTES:
        raise ValueError(f"{source.file} exceeds its size limit")
    if hashlib.sha256(path.read_bytes()).hexdigest() != source.sha256:
        raise ValueError(f"{source.file} does not match its pinned SHA-256")
    return path


def unpack(archive: Path, source: Source, into: Path) -> tuple[Path, int]:
    """Unpack under the data filter; return the tree and its newest file time."""
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        if not members or any(
            not (m.name == source.top or m.name.startswith(source.top + "/")) for m in members
        ):
            raise ValueError(f"{source.file} must hold exactly one {source.top}/ tree")
        epoch = max(int(m.mtime) for m in members)
        tar.extractall(into, filter="data")
    return into / source.top, epoch


def go_environment(go_root: Path, work: Path) -> dict[str, str]:
    return {
        "PATH": f"{go_root / 'bin'}:/usr/bin:/bin",
        "HOME": str(work / "home"),
        "GOROOT": str(go_root),
        "GOPATH": str(work / "gopath"),
        "GOCACHE": str(work / "gocache"),
        "GOMODCACHE": str(work / "gomodcache"),
        # The compiler's own scratch files, which are otherwise in /tmp - a
        # tmpfs too small for them on the build host (26-10-17).
        "GOTMPDIR": str(work),
        "GOTOOLCHAIN": "local",
        "GOFLAGS": "-mod=readonly",
        "GOOS": "linux",
        "GOARCH": "amd64",
        "CGO_ENABLED": "0",
        "GOPROXY": "https://proxy.golang.org",
        "GOSUMDB": "sum.golang.org",
    }


#
# What `go test` runs before the engine is built (26-10-20): the engine's own
# packages, and the two modules it is made of - Coraza, which reads the rules
# and matches them, and the SPOE library HAProxy talks to. Their versions are
# the ones the engine's go.mod names. Upstream's end-to-end tests (`-tags=e2e`)
# need HAProxy and a backend; the rule set's regression tests through the
# built engine are that, and run in CI (tools/crs-regression).
#
TESTED = (
    "./...",
    "github.com/corazawaf/coraza/v3/...",
    "github.com/dropmorepackets/haproxy-go/...",
)


def scanner_dir(cache: Path) -> Path:
    """Where a build cache keeps govulncheck: one per scanner version *and* Go.

    govulncheck reads the standard library as source with the Go it was built
    with. Keyed by its own version only, a cache kept the scanner the old Go
    built after the Go pin moved, and that one need not read the new Go's
    library (26-10-20). The build and the watch both ask here.
    """
    return cache / f"govulncheck-{GOVULNCHECK_VERSION}-{GO_VERSION}"


def upstream_tests(tree: Path, go_root: Path, work: Path) -> str:
    """Run upstream's tests with the pinned Go; refuse the build if any fails.

    `-count=1`, so a result is never a cached one. Returns the report, one line
    per package, without the module downloads.
    """
    go_root = go_root.resolve()  # the tests run inside the source tree
    done = subprocess.run(  # noqa: S603 - pinned toolchain, fixed arguments
        [str(go_root / "bin" / "go"), "test", "-count=1", *TESTED],
        capture_output=True,
        text=True,
        cwd=tree,
        env=go_environment(go_root, work),
        timeout=1800,
    )
    report = "\n".join(
        line
        for line in (done.stdout + done.stderr).splitlines()
        if not line.startswith("go: downloading ")
    ).strip()
    if done.returncode != 0:
        raise ValueError(
            f"upstream's tests failed with {GO_VERSION} (exit {done.returncode}):\n{report}"
        )
    return report


def vulnerability_check(tree: Path, go_root: Path, govulncheck: Path, work: Path) -> str:
    """Refuse a source from which the engine reaches a known vulnerability.

    govulncheck's default reports what the engine's code can call, in its
    modules and in the standard library of the Go that runs it; a module that
    is required but never reached is not a finding. Exit 3 means findings,
    anything else but 0 means the check itself failed - both refuse the build.
    Returns the report, which names the database's date.
    """
    go_root = go_root.resolve()  # the check runs inside the source tree
    environment = go_environment(go_root, work)
    scanner = subprocess.run(  # noqa: S603 - pinned scanner, fixed arguments
        [str(govulncheck.resolve()), "-version"],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
        timeout=120,
    ).stdout
    if f"Scanner: govulncheck@{GOVULNCHECK_VERSION}\n" not in scanner:
        raise ValueError(f"govulncheck is not {GOVULNCHECK_VERSION}")
    done = subprocess.run(  # noqa: S603 - pinned scanner, fixed arguments
        [str(govulncheck.resolve()), "./..."],
        capture_output=True,
        text=True,
        cwd=tree,
        env=environment,
        timeout=1800,
    )
    report = (done.stdout + done.stderr).strip()
    if done.returncode == 3:
        raise ValueError(f"the engine reaches known vulnerabilities:\n{report}")
    if done.returncode != 0:
        raise ValueError(f"govulncheck failed (exit {done.returncode}):\n{report}")
    return f"{scanner.strip()}\n{report}"


def go_build(tree: Path, go_root: Path, work: Path, version: str, *, target: str = ".") -> Path:
    """Build the engine statically with exactly the pinned Go."""
    go_root = go_root.resolve()  # the build runs inside the source tree
    go = go_root / "bin" / "go"
    environment = go_environment(go_root, work)
    toolchain = subprocess.run(  # noqa: S603 - pinned toolchain, fixed arguments
        [str(go), "env", "GOVERSION"],
        check=True,
        capture_output=True,
        text=True,
        env=environment,
        timeout=60,
    ).stdout.strip()
    if toolchain != GO_VERSION:
        raise ValueError(f"Go is {toolchain or 'unknown'}, the package is pinned to {GO_VERSION}")
    output = work / ("convert" if target == "./convert" else "coraza-spoa")
    subprocess.run(  # noqa: S603 - pinned toolchain, fixed arguments
        [
            str(go),
            "build",
            "-trimpath",
            "-buildvcs=false",
            f"-ldflags=-buildid= -X main.version=v{version}",
            "-o",
            str(output),
            target,
        ],
        check=True,
        cwd=tree,
        env=environment,
        timeout=1800,
    )
    if not output.read_bytes()[:4] == b"\x7fELF":
        raise ValueError("the engine build did not produce an ELF binary")
    return output


def build_coraza(
    source_dir: Path,
    go_root: Path,
    output_dir: Path,
    *,
    govulncheck: Path | None = None,
    source: Source = CORAZA,
    built: Path | None = None,
) -> Path:
    """`built` skips the check and the Go build - for tests, which have neither network nor Go."""
    return build_engine(source_dir, go_root, output_dir, govulncheck, source, built)


def build_vpatch(
    source_dir: Path,
    go_root: Path,
    output_dir: Path,
    *,
    govulncheck: Path | None = None,
    source: Source = CORAZA,
    crowdsec: Source = CROWDSEC,
    built: tuple[Path, Path] | None = None,
) -> Path:
    return build_engine(
        source_dir,
        go_root,
        output_dir,
        govulncheck,
        source,
        built[0] if built else None,
        crowdsec,
        built[1] if built else None,
    )


def converter_files() -> list[str]:
    """Every Go file of the converter's, so one added there is in the package and its record."""

    return sorted(path.name for path in file_state.glob(VPATCH / "convert", "*.go"))


def make_vpatch(tree: Path, hub: Path) -> None:
    """The engine's source made virtual patching's: CrowdSec's fork, our converter, their parser."""

    for filename in ("go.mod", "go.sum"):
        shutil.copyfile(VPATCH / filename, tree / filename)
    rules = tree / "convert/appsec_rule"
    rules.mkdir(parents=True)
    for filename in converter_files():
        shutil.copyfile(VPATCH / "convert" / filename, rules.parent / filename)
    for filename in ("appsec_rule.go", "modsecurity.go", "types.go"):
        shutil.copyfile(hub / "pkg/appsec/appsec_rule" / filename, rules / filename)


def build_engine(
    source_dir: Path,
    go_root: Path,
    output_dir: Path,
    govulncheck: Path | None,
    source: Source,
    built: Path | None,
    crowdsec: Source | None = None,
    converter: Path | None = None,
) -> Path:
    engine = "vpatch" if crowdsec else "coraza"
    revision = VPATCH_REVISION if crowdsec else CORAZA_REVISION
    name = f"haprion-{engine}-spoa"
    unit = f"{engine}-spoa.service"
    libexec = f"usr/lib/{name}"
    archive = verified(source_dir, source)
    with tempfile.TemporaryDirectory(prefix="coraza-package-") as directory:
        work = Path(directory)
        tree, epoch = unpack(archive, source, work / "src")
        licence = (tree / "LICENSE").read_bytes()
        details = "rules: none - the embedded rule set is not used; releases carry the CRS\n"
        if crowdsec:
            hub, stamp = unpack(verified(source_dir, crowdsec), crowdsec, work / "hub")
            epoch = max(epoch, stamp)
            licence += b"\nCrowdSec appsec_rule\n" + (hub / "LICENSE").read_bytes()
            details = (
                f"crowdsec: {crowdsec.version} {crowdsec.url}\ncrowdsec_sha256: {crowdsec.sha256}\n"
                f"govulncheck: {GOVULNCHECK_VERSION}\n"
            )
            for filename in (
                "go.mod",
                "go.sum",
                *(f"convert/{name}" for name in converter_files()),
            ):
                path = VPATCH / filename
                details += f"{filename}_sha256: {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
            for line in (VPATCH / "go.mod").read_text().splitlines():
                if line.startswith("replace "):
                    details += line + "\n"
            if built is None:
                make_vpatch(tree, hub)
        if built is None:
            if govulncheck is None:
                raise ValueError("building the engine needs govulncheck")
            print(vulnerability_check(tree, go_root, govulncheck, work), file=sys.stderr)
            print(upstream_tests(tree, go_root, work), file=sys.stderr)
        binary = built or go_build(tree, go_root, work, source.version)
        root = work / "root"
        doc = f"usr/share/doc/{name}"
        service = UNIT_FILE
        if crowdsec:
            service = unit_file(engine, JOURNAL_NAMESPACE, 15, 20)
            converter = converter or go_build(
                tree, go_root, work, source.version, target="./convert"
            )
            write(root, f"{libexec}/convert", converter.read_bytes(), 0o755)
        write(root, f"usr/sbin/{engine}-spoa", binary.read_bytes(), 0o755)
        write(root, f"usr/lib/systemd/system/{unit}", service.encode(), 0o644)
        write(root, f"{libexec}/wait-listening", WAIT_LISTENING.encode(), 0o755)
        if not crowdsec:
            write(
                root,
                f"usr/lib/systemd/journald@{JOURNAL_NAMESPACE}.conf.d/haprion.conf",
                JOURNAL_CONF.encode(),
                0o644,
            )
        write(root, f"{doc}/copyright", licence, 0o644)
        write(
            root,
            f"{doc}/BUILD",
            (
                f"source: {source.url}\nsource_sha256: {source.sha256}\ngo: {GO_VERSION}\n"
                f"flags: CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags='-buildid= -X main.version=v{source.version}'\n"
                f"{details}"
            ).encode(),
            0o644,
        )
        for filename, script in (("postinst", POSTINST), ("prerm", PRERM), ("postrm", POSTRM)):
            write(root, f"DEBIAN/{filename}", script.replace(UNIT, unit).encode(), 0o755)
        return package(
            root,
            {
                "Package": name,
                "Version": f"{source.version}-{revision}",
                "Architecture": "amd64",
                "Depends": DEPENDS,
                "Section": "net",
                "Priority": "optional",
                "Homepage": "https://github.com/corazawaf/coraza-spoa",
                "Description": "Coraza SPOA web application firewall engine for HAProxy\n"
                " Built by Haprion from the pinned upstream source. The rules\n"
                " arrive with each published cluster release.",
            },
            output_dir,
            epoch,
        )


def build_crs(
    source_dir: Path,
    output_dir: Path,
    *,
    source: Source = CRS,
    plugins: dict[str, Source] | None = None,
) -> Path:
    archive = verified(source_dir, source)
    plugins = PLUGINS if plugins is None else plugins
    with tempfile.TemporaryDirectory(prefix="crs-package-") as directory:
        work = Path(directory)
        tree, epoch = unpack(archive, source, work / "src")
        root = work / "root"
        share = "usr/share/haprion/crs"
        write(
            root,
            f"{share}/crs-setup.conf.example",
            (tree / "crs-setup.conf.example").read_bytes(),
            0o644,
        )
        rules = sorted(
            p for p in (tree / "rules").iterdir() if p.suffix in {".conf", ".data", ".example"}
        )
        if not any(p.suffix == ".conf" for p in rules):
            raise ValueError("the rule set holds no rules")
        for path in rules:
            if not file_state.is_file(path):
                raise ValueError(f"{path.name} is not a regular file")
            write(root, f"{share}/rules/{path.name}", path.read_bytes(), 0o644)
        write(
            root,
            "usr/share/doc/haprion-crs/copyright",
            (tree / "LICENSE").read_bytes(),
            0o644,
        )
        for name, plugin in sorted(plugins.items()):
            files, licence, plugin_epoch = plugin_files(
                verified(source_dir, plugin), plugin, name, work / f"plugin-{name}"
            )
            epoch = max(epoch, plugin_epoch)
            for file_name, content in files.items():
                write(root, f"{share}/plugins/{file_name}", content, 0o644)
            write(
                root,
                f"usr/share/doc/haprion-crs/{name}-rule-exclusions-plugin/copyright",
                licence,
                0o644,
            )
        write(root, f"{share}/VERSION", f"{source.version}\n".encode(), 0o644)
        return package(
            root,
            {
                "Package": "haprion-crs",
                "Version": f"{source.version}-{CRS_REVISION}",
                "Architecture": "all",
                "Section": "net",
                "Priority": "optional",
                "Homepage": "https://coreruleset.org",
                "Description": "OWASP Core Rule Set for Haprion\n"
                " The rule files the manager copies into each published cluster release,\n"
                " with the rule set's exclusion plugins for " + ", ".join(sorted(plugins)) + ".",
            },
            output_dir,
            epoch,
        )


def plugin_files(
    archive: Path, source: Source, name: str, into: Path
) -> tuple[dict[str, bytes], bytes, int]:
    """A plugin's rule files by name, its licence and its newest file time.

    Only the files a plugin is made of - its configuration, and what it runs
    before and after the rule set - and the first two always: a file of
    another kind is refused rather than carried unread.
    """

    tree, epoch = unpack(archive, source, into)
    directory = tree / "plugins"
    if not file_state.is_dir(directory):
        raise ValueError(f"{source.file} holds no plugins/ directory")
    allowed = {f"{name}-rule-exclusions-{part}.conf" for part in PLUGIN_PARTS}
    files: dict[str, bytes] = {}
    for path in sorted(directory.iterdir()):
        if path.name not in allowed:
            raise ValueError(f"{source.file}: plugins/{path.name} is not one of the plugin's files")
        if not file_state.is_file(path):
            raise ValueError(f"{source.file}: plugins/{path.name} is not a regular file")
        files[path.name] = path.read_bytes()
    for part in PLUGIN_REQUIRED:
        if f"{name}-rule-exclusions-{part}.conf" not in files:
            raise ValueError(f"{source.file} holds no {name}-rule-exclusions-{part}.conf")
    licence = tree / "LICENSE"
    if not file_state.is_file(licence):
        raise ValueError(f"{source.file} holds no LICENSE")
    return files, licence.read_bytes(), epoch


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("package", choices=("coraza", "crs", "vpatch"))
    parser.add_argument(
        "--source-dir", type=Path, required=True, help="directory holding the pinned archive"
    )
    parser.add_argument("--go-root", type=Path, help=f"a {GO_VERSION} toolchain (engines only)")
    parser.add_argument(
        "--govulncheck",
        type=Path,
        help=f"a govulncheck {GOVULNCHECK_VERSION} binary (engines only)",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.package != "crs":
            if args.go_root is None or args.govulncheck is None:
                parser.error(f"{args.package} needs --go-root and --govulncheck")
            builder = build_vpatch if args.package == "vpatch" else build_coraza
            target = builder(
                args.source_dir, args.go_root, args.output_dir, govulncheck=args.govulncheck
            )
        else:
            target = build_crs(args.source_dir, args.output_dir)
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        parser.exit(1, f"package build failed: {exc}\n")
    print(f"{hashlib.sha256(target.read_bytes()).hexdigest()}  {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
