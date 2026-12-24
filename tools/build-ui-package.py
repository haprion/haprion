#!/usr/bin/env python3
"""Build the web interface package, `haprion-ui`, for one distribution (B266).

The interface runs from a virtual environment, and a virtual environment is
neither relocatable nor portable between Python versions: every console script
names the interpreter by absolute path, and the binary wheels are built for one
Python. So the release is built where it will run - at its final path,
`/opt/haprion-ui/releases/<version>-<commit>`, against the distribution's own
`/usr/bin/python3` - inside a container of that distribution (podman, rootless):

    ubuntu26.04   Python 3.14
    debian13      Python 3.13

The package carries that release as a tar archive with its migration bundle
and the tool that applies it, and the platform's own installation:

    /usr/lib/haprion/ui/            the release archive and PAYLOAD, which names
                                    it with its digest
    /usr/share/haprion-ui/install/  the platform steps (install/platform with
                                    lib.sh, node-lib.sh, accounts.sh,
                                    manager-accounts.sh and
                                    defaults.sh), and beside it the tools and
                                    certbot lock the optional steps use
    /usr/sbin/haprion-<command>     backup, drain, export, profiles, retention,
                                    rollback, settings, setup, tls, user, web

`postinst` unpacks the release after checking the archive's digest. On an
installation that already has a `current`, it then runs the whole
`update-platform-release` (B266, D2): check, migration, worker paused,
activation, proof, rollback on failure - and fails, leaving the package
unconfigured with the previous release running, when that does. On a first
installation it activates nothing and names the next step (model C).

The same commit, distribution image and lock give the same bytes, measured
26-10-09: the two local distributions are built as wheels first (the wheel
build is reproducible) and installed from files; uv's own cache key, which
holds the time of installation and which nothing reads at run time, is removed
from each package with its line in RECORD; the archive is sorted, root-owned and
dated at the commit. The image is named by digest in the package's BUILD file,
because a newer image with a newer Python is a different release.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from haprion import (
    file_state,
    node_package,  # the path above comes first
)
from haprion.debian_package import package, write

PACKAGE = "haprion-ui"
LIB = "usr/lib/haprion/ui"
ROOT = "/opt/haprion-ui"


@dataclass(frozen=True, slots=True)
class Distribution:
    image: str
    suffix: str
    python: str


DISTRIBUTIONS = {
    "ubuntu26.04": Distribution("docker.io/library/ubuntu:26.04", "~ubuntu26.04", "3.14"),
    "debian13": Distribution("docker.io/library/debian:13", "~deb13", "3.13"),
}
#
# Runs inside the container, as its root - which rootless podman maps to the
# operator's own account outside it. The source is mounted read-only and
# copied, because the builds write into the tree.
#
BUILD = r"""#!/bin/sh
set -eu
export DEBIAN_FRONTEND=noninteractive UV_CACHE_DIR=/uv-cache
apt-get update -qq >/dev/null
apt-get install -y -qq --no-install-recommends python3 ca-certificates >/dev/null
R="/opt/haprion-ui/releases/$RELEASE_ID"
mkdir -p "$R" /wheels
cp -a /src-ro /src
cd /src && /uv build -q --wheel --out-dir /wheels .
cd /src/ui && /uv build -q --wheel --out-dir /wheels .
UV_PROJECT_ENVIRONMENT="$R/venv" /uv sync -q --locked --no-dev --no-editable \
    --no-install-project --no-install-package haprion \
    --python /usr/bin/python3 --python-preference only-system
/uv pip install -q --no-cache --python "$R/venv/bin/python" --no-deps /wheels/*.whl
find "$R" -name __pycache__ -prune -exec rm -rf {} +
python3 - "$R/venv" <<'PY'
import sys
from pathlib import Path
for cache in Path(sys.argv[1]).glob("lib/python3*/site-packages/*.dist-info/uv_cache.json"):
    record = cache.parent / "RECORD"
    name = f"{cache.parent.name}/uv_cache.json,"
    lines = record.read_text().splitlines(keepends=True)
    record.write_text("".join(line for line in lines if not line.startswith(name)))
    cache.unlink()
PY
mkdir -p "$R/migration"
cp /src/ui/alembic.ini "$R/migration/alembic.ini"
cd /src/ui && find migrations -type f -not -path '*/__pycache__/*' -exec cp --parents {} "$R/migration/" \;
cd /src/ui && /uv export -q --locked --only-group migrate --no-emit-project -o /tmp/migrate.txt
/uv pip install -q --python "$R/venv/bin/python" --target "$R/migration/lib" --require-hashes \
    -r /tmp/migrate.txt
find "$R" -name __pycache__ -prune -exec rm -rf {} +
python3 - "$R" <<'PY'
import sys
from pathlib import Path
for cache in Path(sys.argv[1]).glob("migration/lib/*.dist-info/uv_cache.json"):
    record = cache.parent / "RECORD"
    name = f"{cache.parent.name}/uv_cache.json,"
    lines = record.read_text().splitlines(keepends=True)
    record.write_text("".join(line for line in lines if not line.startswith(name)))
    cache.unlink()
PY
"$R/venv/bin/python" -B -c 'import haprion_ui.app, haprion.cluster_status, haprion.inventory'
PYTHONPATH="$R/migration/lib" "$R/venv/bin/python" -B -c 'import alembic.config, sqlalchemy, psycopg'
# The installed packages are copied from the mounted uv cache with the modes
# the operator's umask gave them there, and uv leaves its .lock files 0666:
# the archive's modes are set here, not inherited (26-10-18).
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    --mode=u+rw,go=rX \
    --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime \
    -cf /out/release.tar -C / "${R#/}"
"""
SHARE = "usr/share/haprion-ui"
#
# What the package carries of the source tree besides the release: the platform
# steps with the library they source, the manager's steps and `haprion-setup`
# that runs them all (26-10-17: a manager is installed from packages alone, no
# source tree on the machine), what those steps read from beside them - the
# accounts, the tmpfiles rule and the repository keys - the tools and lock the
# optional steps read (`<source-tree>` is then /usr/share/haprion-ui), and the
# commands, under /usr/sbin.
#
SHARED = (
    "install/lib.sh",
    "install/node-lib.sh",
    "install/accounts.sh",
    "install/manager-accounts.sh",
    "install/defaults.sh",
    "install/setup.sh",
    "install/haprion-setup",
    "install/remove-manager",
    "install/removal.py",
    "install/01-manager-prepare",
    "install/02-manager-config",
    "install/03-manager-keys",
    "install/05-verify",
    "install/answers.example.env",
    "install/certbot-deploy-hook",
    "install/apt-keys/",
    "install/sysusers/",
    "install/tmpfiles/",
    "install/platform/",
)
#
# HAProxy's repository keys live with the engine in the source tree; in the
# package they go beside dnsdist's, where node-lib.sh looks first. Never under
# src/: the tools take a src/haprion beside them for a source tree and would
# import the engine from it rather than from the installed CLI release.
#
MOVED = (("src/haprion/apt-keys/", "install/apt-keys/"),)
#
# haprion-setup finds its steps beside itself (`readlink -f "$0"`), so the
# command under /usr/sbin hands over to the copy among them.
#
SETUP_COMMAND = f"""\
#!/bin/sh
exec /{SHARE}/install/haprion-setup "$@"
"""
TOOLS = (
    "tools/dns-profile-keys.py",
    "tools/install-certbot-env.py",
    "tools/install-scep-client.py",
    "certbot/",
)
COMMANDS = (
    "api-token",
    "backup",
    "blocklists",
    "path-lists",
    "drain",
    "export",
    "profiles",
    "retention",
    "rollback",
    "settings",
    "tls",
    "user",
    "web",
)
#
# What `update-platform-release` leaves while an update is under way: until it
# is proved, or the previous release runs again. With its release current
# already, the update is run again all the same - an update stopped between
# the switch and the proof, by a rollback that failed or by a power cut, was
# otherwise taken as done (review 26-10-29, A02).
#
UPDATE_STATE = "/var/lib/haprion-ui/platform-update"
UPDATE_MARKER = f"{UPDATE_STATE}/update"
#
# The archive is unpacked beside the releases and moved into place whole, so
# an interrupted unpack never leaves a directory that looks like a release.
# Its digest is checked first: PAYLOAD came in the same package, and a damaged
# archive must stop here rather than half-way through an update.
#
# A release on disk is unpacked over only when it is not whole - the four parts
# `install-ui-release` asks for - and does not run: the directory is moved
# aside, so that "reinstall the package", which that script says, does what it
# says. One that runs is said so and left alone (review 26-10-30, U5).
#
RESTORE_STOPPED = "/run/haprion/restore-stopped"
# There from pg_restore until the database is proven; a reboot keeps it (E1).
RESTORE_MARKER = "/var/lib/haprion/database-restore/restoring"
RELEASE_LOCK = "/run/haprion/ui-release.lock"
#
# Before dpkg unpacks anything (review 2026-11-05, R11): a restore that runs
# reads the steps and PAYLOAD this package replaces, and ran the new 03-verify
# against the old schema with the services down. Refused while one runs - it
# holds the release lock - or stopped the services and did not finish. The lock
# file is only looked at, never made: `flock` creates a missing one.
#
PREINST = f"""\
#!/bin/sh
set -e
if [ "$1" = upgrade ]; then
    if [ -e {RELEASE_LOCK} ] && ! flock -n {RELEASE_LOCK} true; then
        echo "haprion-ui: an update, a rollback, a setup of the UI release or a restore is running; nothing was changed." >&2
        echo "haprion-ui: when it is done, upgrade again" >&2
        exit 1
    fi
    if [ -e {RESTORE_STOPPED} ] || [ -e {RESTORE_MARKER} ]; then
        echo "haprion-ui: a restore stopped the services and did not finish; nothing was changed." >&2
        echo "haprion-ui: run it again first: sudo haprion-backup restore <dump>, then upgrade again" >&2
        exit 1
    fi
fi
"""
POSTINST = f"""\
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    . /{LIB}/PAYLOAD
    release="{ROOT}/releases/$RELEASE_ID"
    if [ -d "$release" ]; then
        missing=""
        for part in venv/bin/python migration/alembic.ini migration/migrations/env.py migration/lib/alembic; do
            [ -e "$release/$part" ] || missing="$part"
        done
        if [ -n "$missing" ]; then
            if [ "$(readlink {ROOT}/current || true)" = "$release" ]; then
                echo "haprion-ui: release $RELEASE_ID runs and has no $missing; it is not unpacked over while it runs." >&2
                echo "haprion-ui: switch to another release first: sudo haprion-rollback, then: sudo dpkg --configure -a" >&2
                exit 1
            fi
            echo "haprion-ui: release $RELEASE_ID has no $missing; unpacking it again"
            rm -rf {ROOT}/.unpack.*
            mv -T "$release" {ROOT}/.unpack.damaged
        fi
    fi
    if [ ! -d "$release" ]; then
        echo "$RELEASE_SHA256  /{LIB}/$RELEASE_ARCHIVE" | sha256sum --check --quiet
        mkdir -p {ROOT}/releases
        # A failed tar under set -e left its directory; dpkg's lock means no
        # live run owns one now (review 26-10-24, 03-09).
        rm -rf {ROOT}/.unpack.*
        unpack="$(mktemp -d {ROOT}/.unpack.XXXXXX)"
        tar -xf "/{LIB}/$RELEASE_ARCHIVE" -C "$unpack"
        mv -T "$unpack{ROOT}/releases/$RELEASE_ID" "$release"
        rm -rf "$unpack"
    fi
    if [ "$(readlink {ROOT}/current || true)" = "$release" ] && [ ! -e {UPDATE_MARKER} ]; then
        echo "haprion-ui: release $RELEASE_ID is already current"
    elif [ -L {ROOT}/current ]; then
        /{SHARE}/install/platform/update-platform-release "$RELEASE_ID"
    else
        echo "haprion-ui: release $RELEASE_ID is prepared in $release"
        echo "haprion-ui: a first installation continues with: sudo haprion-setup"
    fi
    #
    # HAProxy's repository follows the branch this release is made for, and the
    # next apt upgrade takes it (node-lib.sh). Never a reason for the update to fail.
    #
    bash -c 'cd /{SHARE}/install && . ./node-lib.sh && follow_haproxy_branch || exit 1' \
        || echo "haprion-ui: WARNING: HAProxy's repository could not be changed; run  sudo dpkg-reconfigure haprion-ui" >&2
fi
"""
#
# The releases under /opt/haprion-ui are the installer's, not dpkg's (model C);
# purge is what removes them, and the state of an update under way with them:
# it names those releases, and a marker left behind stopped every update of the
# next installation (review 26-10-29, AA04). Configuration under /etc/haprion
# and the data under /var/lib/haprion-ui are the operator's and stay.
#
POSTRM = f"""\
#!/bin/sh
set -e
if [ "$1" = purge ]; then
    rm -rf {ROOT} {UPDATE_STATE}
fi
"""


class BuildError(RuntimeError):
    """A fail-closed package build error."""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(source: Path, *arguments: str) -> bytes:
    return subprocess.run(  # noqa: S603 - fixed executable and internal git arguments
        ["/usr/bin/git", "-C", str(source), *arguments], check=True, capture_output=True
    ).stdout


def uv_cache() -> Path:
    """The uv cache a build mounts: UV_CACHE_DIR when set, as uv reads it, and made
    when missing - podman refuses to mount a directory that is not there. The
    certbot build mounts the same (review 26-10-24, 14-07)."""

    cache = Path(os.environ.get("UV_CACHE_DIR") or Path.home() / ".cache/uv")
    cache.mkdir(parents=True, exist_ok=True)
    return cache


def image_digest(podman: Path, image: str) -> str:
    subprocess.run([str(podman), "pull", "-q", image], check=True, capture_output=True)  # noqa: S603
    digest = subprocess.run(  # noqa: S603 - the operator's podman, fixed arguments
        [str(podman), "image", "inspect", "--format", "{{.Digest}}", image],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    if not digest.startswith("sha256:"):
        raise BuildError(f"{image} has no digest")
    return digest


def build_release(
    source: Path,
    commit: str,
    epoch: int,
    release_id: str,
    image: str,
    uv: Path,
    podman: Path,
    work: Path,
) -> Path:
    tree, out = work / "src", work / "out"
    tree.mkdir()
    out.mkdir()
    with tarfile.open(fileobj=io.BytesIO(_git(source, "archive", "--format=tar", commit))) as tar:
        tar.extractall(tree, filter="data")
    script = work / "build.sh"
    script.write_text(BUILD)
    script.chmod(0o755)
    cache = uv_cache()
    subprocess.run(  # noqa: S603 - the operator's podman, fixed arguments
        [
            str(podman), "run", "--rm",
            "-e", f"RELEASE_ID={release_id}",
            "-e", f"SOURCE_DATE_EPOCH={epoch}",
            "-v", f"{tree}:/src-ro:ro",
            "-v", f"{script}:/build.sh:ro",
            "-v", f"{uv}:/uv:ro",
            "-v", f"{cache}:/uv-cache",
            "-v", f"{out}:/out",
            image, "/build.sh",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    archive = out / "release.tar"
    if not file_state.is_file(archive):
        raise BuildError("the container made no release archive")
    return archive


def shared_files(tree: Path) -> list[tuple[str, Path]]:
    """The source tree's files the package carries, by their path in the tree."""

    found: list[tuple[str, Path]] = []
    for entry, published in MOVED:
        path = tree / entry
        if not file_state.is_dir(path):
            raise BuildError(f"the source tree has no {entry}")
        found += [
            (published + f.relative_to(path).as_posix(), f)
            for f in sorted(file_state.rglob(path))
            if file_state.is_file(f)
        ]
    for entry in (*SHARED, *TOOLS):
        path = tree / entry
        if entry.endswith("/"):
            if not file_state.is_dir(path):
                raise BuildError(f"the source tree has no {entry}")
            found += [
                (f.relative_to(tree).as_posix(), f)
                for f in sorted(file_state.rglob(path))
                if file_state.is_file(f) and "__pycache__" not in f.parts
            ]
        elif file_state.is_file(path):
            found.append((entry, path))
        else:
            raise BuildError(f"the source tree has no {entry}")
    return found


def assemble(
    root: Path,
    *,
    tree: Path,
    archive: Path,
    release_id: str,
    licence: bytes,
    commit: str,
    image: str,
    digest: str,
) -> None:
    name = f"release-{release_id}.tar"
    write(root, f"{LIB}/{name}", archive.read_bytes(), 0o644)
    write(
        root,
        f"{LIB}/PAYLOAD",
        f"RELEASE_ID={release_id}\nRELEASE_ARCHIVE={name}\nRELEASE_SHA256={sha256(archive)}\n".encode(),
        0o644,
    )
    write(
        root, "usr/share/doc/haprion-ui/copyright", node_package.COPYRIGHT_HEADER + licence, 0o644
    )
    write(
        root,
        "usr/share/doc/haprion-ui/BUILD",
        f"commit: {commit}\nimage: {image}@{digest}\nrelease_sha256: {sha256(archive)}\n".encode(),
        0o644,
    )
    for relative, path in shared_files(tree):
        mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
        write(root, f"{SHARE}/{relative}", path.read_bytes(), mode)
    for command in COMMANDS:
        source = tree / f"install/platform/bin/haprion-{command}"
        write(root, f"usr/sbin/haprion-{command}", source.read_bytes(), 0o755)
    write(root, "usr/sbin/haprion-setup", SETUP_COMMAND.encode(), 0o755)
    write(root, "DEBIAN/preinst", PREINST.encode(), 0o755)
    write(root, "DEBIAN/postinst", POSTINST.encode(), 0o755)
    write(root, "DEBIAN/postrm", POSTRM.encode(), 0o755)


#
# Every package whose command the platform steps and haprion-setup run,
# beside the engine's (tests/test_package_commands.py holds it to them).
#
UI_DEPENDS = (
    "nginx, postgresql-common, ca-certificates, sudo, curl, iproute2, openssl, openssh-client, "
    "git, passwd, systemd, apt, mawk | awk"
)


def depends(python: str, engine_api: int) -> str:
    """The distribution's Python, and an engine at the API level this release requires.

    `haprion-engine` is what `haprion-cli` provides at its own level, so apt
    refuses a CLI downgrade below it instead of the engine changing under a
    running interface unseen (review 2026-10-22, 6-4).
    """

    major, minor = (int(part) for part in python.split("."))
    return (
        f"python3 (>= {major}.{minor}), python3 (<< {major}.{minor + 1}), haprion-cli, "
        f"haprion-engine (>= {engine_api}), haprion-certbot, haprion-scep, {UI_DEPENDS}"
    )


def required_engine_api(source: Path, commit: str) -> int:
    document = json.loads(_git(source, "show", f"{commit}:ui/src/haprion_ui/compatibility.json"))
    return int(document["requires"]["engine_api"])


def build(source: Path, output_dir: Path, distribution: str, uv: Path, podman: Path) -> Path:
    target = DISTRIBUTIONS[distribution]
    source = source.resolve(strict=True)
    commit = node_package.source_commit(source)
    output_dir.mkdir(parents=True, exist_ok=True)
    epoch = int(_git(source, "show", "-s", "--format=%ct", commit).decode().strip())
    project = tomllib.loads(_git(source, "show", f"{commit}:ui/pyproject.toml").decode())
    version = node_package.version_for(str(project["project"]["version"]), epoch, commit)
    upstream = version.split("+", 1)[0]
    release_id = f"{upstream}-{commit[:12]}"
    digest = image_digest(podman, target.image)
    with tempfile.TemporaryDirectory(prefix="haprion-ui-package-") as directory:
        work = Path(directory)
        archive = build_release(source, commit, epoch, release_id, target.image, uv, podman, work)
        root = work / "root"
        assemble(
            root,
            tree=work / "src",
            archive=archive,
            release_id=release_id,
            licence=_git(source, "show", f"{commit}:LICENSE"),
            commit=commit,
            image=target.image,
            digest=digest,
        )
        return package(
            root,
            {
                "Package": PACKAGE,
                "Version": f"{version}{target.suffix}",
                "Architecture": "amd64",
                "Depends": depends(target.python, required_engine_api(source, commit)),
                "Section": "net",
                "Priority": "optional",
                "Description": "Haprion web interface\n"
                " The release of the web interface for one distribution's Python,\n"
                " unpacked under /opt/haprion-ui and made current by the platform's\n"
                " own update when the package is installed over a running one.",
            },
            output_dir,
            epoch,
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--distribution", choices=sorted(DISTRIBUTIONS), required=True)
    parser.add_argument("--uv", type=Path, default=shutil.which("uv"))
    parser.add_argument("--podman", type=Path, default=shutil.which("podman"))
    args = parser.parse_args()
    if args.uv is None or args.podman is None:
        parser.error("pass --uv and --podman, or put them on PATH")
    try:
        target = build(args.source, args.output_dir, args.distribution, args.uv, args.podman)
    except (BuildError, node_package.PackageError, ValueError, OSError) as exc:
        parser.exit(1, f"package build failed: {exc}\n")
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or b"").decode(errors="replace").strip().splitlines()[-3:]
        parser.exit(1, f"package build failed: {' / '.join(detail) or exc}\n")
    print(json.dumps({"package": str(target), "sha256": sha256(target)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
