#!/usr/bin/env python3
"""Install a verified Haprion wheel into an immutable release directory."""

from __future__ import annotations

import argparse
import configparser
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Sequence
from email.parser import BytesParser
from pathlib import Path, PurePosixPath


class file_state:
    """`haprion.file_state`'s five questions, which this file cannot import: Python 3.13's answers on every
    Python. A copy, held to the module by `tests/test_file_state_use.py`."""

    @staticmethod
    def exists(path: str | os.PathLike[str]) -> bool:
        """`Path.exists`: something is there, a link followed."""

        try:
            os.stat(path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False
        return True

    @staticmethod
    def lexists(path: str | os.PathLike[str]) -> bool:
        """`os.path.lexists` as a question that raises: something is there, a link not followed."""

        try:
            os.lstat(path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False
        return True

    @staticmethod
    def is_file(path: str | os.PathLike[str]) -> bool:
        """`Path.is_file`: a regular file, a link followed."""

        try:
            return stat.S_ISREG(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_dir(path: str | os.PathLike[str]) -> bool:
        """`Path.is_dir`: a directory, a link followed."""

        try:
            return stat.S_ISDIR(os.stat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def is_symlink(path: str | os.PathLike[str]) -> bool:
        """`Path.is_symlink`."""

        try:
            return stat.S_ISLNK(os.lstat(path).st_mode)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
                return False
            raise
        except ValueError:
            return False

    @staticmethod
    def glob(directory: str | os.PathLike[str], pattern: str) -> list[Path]:
        """`Path.glob` for plain segments (no `**`), in path order; an unreadable directory raised."""

        import fnmatch

        found = [Path(directory)]
        for part in pattern.split("/"):
            if part in ("", ".", "..") or "**" in part:
                raise ValueError(f"not a pattern of plain segments: {pattern!r}")
            matched: list[Path] = []
            for base in found:
                try:
                    with os.scandir(base) as entries:
                        names = [entry.name for entry in entries]
                except (FileNotFoundError, NotADirectoryError):
                    continue
                matched.extend(base / name for name in names if fnmatch.fnmatchcase(name, part))
            found = matched
        return sorted(found)

    @staticmethod
    def rglob(directory: str | os.PathLike[str], pattern: str = "*") -> list[Path]:
        """`Path.rglob`, in path order; an unreadable directory raised, a link to one not entered."""

        import fnmatch

        top = os.fspath(directory)

        def fail(error: OSError) -> None:
            if error.filename == top and isinstance(error, (FileNotFoundError, NotADirectoryError)):
                return
            raise error

        found: list[Path] = []
        for base, directories, files in os.walk(top, onerror=fail):
            found.extend(
                Path(base) / name
                for name in (*directories, *files)
                if fnmatch.fnmatchcase(name, pattern)
            )
        return sorted(found)


DEFAULT_TARGET = Path("/opt/haprion")
DEFAULT_PYTHON = Path("/usr/bin/python3")
#
# How many releases stay on disk after a successful activation (B156). Ten is
# about a day of an intensive development day, and enough because a release is
# reproducible from its commit: both this wheel and the UI release are built
# from `git archive <commit>`, so removing an old directory loses nothing Git
# holds. The release just activated and the one it replaced are always kept,
# whatever the number - the rollback path must never be the one pruned.
#
DEFAULT_KEEP = 10
# Beside INSTALLATION.json in the release; `haprion.node_package` finds it there.
NODE_PACKAGE_NAME = "haprion-node.deb"
# And the WAF engine's; `haprion.waf_engine_package` finds it there.
WAF_ENGINE_PACKAGE_NAME = "haprion-coraza-spoa.deb"
# And the virtual patching engine's; `haprion.vpatch_engine_package`.
VPATCH_ENGINE_PACKAGE_NAME = "haprion-vpatch-spoa.deb"
# And the repository key's, which the node package depends on (B339).
KEYRING_PACKAGE_NAME = "haprion-archive-keyring.deb"
EXPECTED_PROJECT = "haprion"
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
ENTRY_POINT_PATTERN = re.compile(
    r"(?P<module>haprion(?:\.[a-z_][a-z0-9_]*)*):(?P<callable>[a-z_][a-z0-9_]*)"
)
SCRIPT_NAME_PATTERN = re.compile(r"haprion-[a-z0-9-]+")


class InstallError(RuntimeError):
    """A fail-closed installation error."""


#
# The runtime policy the CLI release reads, the one `haprion.config` names.
#
DEFAULT_POLICY = Path("/etc/haprion/runtime-policy.yaml")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_safe_absolute_path(path: Path, *, label: str) -> Path:
    if not path.is_absolute():
        raise InstallError(f"{label} must be an absolute path")
    resolved = path.resolve(strict=False)
    if resolved != path:
        raise InstallError(f"{label} may not traverse symlinks")
    return path


def inspect_runtime(python: Path) -> dict[str, str]:
    if not python.is_absolute() or not file_state.is_file(python) or not os.access(python, os.X_OK):
        raise InstallError("runtime Python must be an executable absolute file")
    probe = (
        "import importlib.metadata,json,sys;"
        "print(json.dumps({'python':'.'.join(map(str,sys.version_info[:3])),"
        "'pyyaml':importlib.metadata.version('PyYAML'),"
        "'pynacl':importlib.metadata.version('PyNaCl'),"
        "'psycopg':importlib.metadata.version('psycopg')}))"
    )
    try:
        completed = subprocess.run(  # noqa: S603 - validated absolute interpreter, fixed argv
            [str(python), "-I", "-c", probe],
            check=True,
            capture_output=True,
            text=True,
            timeout=15,
        )
        result = json.loads(completed.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, KeyError) as exc:
        raise InstallError(f"runtime Python/PyYAML/PyNaCl/psycopg probe failed: {exc}") from exc
    if not isinstance(result, dict) or not all(
        isinstance(result.get(key), str) for key in ("python", "pyyaml", "pynacl", "psycopg")
    ):
        raise InstallError("runtime Python/PyYAML/PyNaCl/psycopg probe returned invalid data")
    python_version = tuple(int(part) for part in result["python"].split("."))
    yaml_major = int(result["pyyaml"].split(".", maxsplit=1)[0])
    if python_version < (3, 13, 0):
        raise InstallError("runtime Python must be version 3.13 or newer")
    if yaml_major != 6:
        raise InstallError("runtime PyYAML must be major version 6")
    #
    # PyNaCl seals DNS provider credentials between the web and the root
    # helper (B146). The distribution's python3-nacl, like its PyYAML: the
    # release runs on the system interpreter and carries no packages of its
    # own. Its absence is named here, before anything is unpacked.
    #
    nacl_major = int(result["pynacl"].split(".", maxsplit=1)[0])
    if nacl_major != 1:
        raise InstallError("runtime PyNaCl must be major version 1")
    psycopg_major = int(result["psycopg"].split(".", maxsplit=1)[0])
    if psycopg_major != 3:
        raise InstallError("runtime psycopg must be major version 3")
    return {
        "python": result["python"],
        "pyyaml": result["pyyaml"],
        "pynacl": result["pynacl"],
        "psycopg": result["psycopg"],
    }


def _safe_member(name: str) -> PurePosixPath:
    member = PurePosixPath(name)
    if not name or member.is_absolute() or ".." in member.parts or "" in member.parts:
        raise InstallError(f"wheel contains an unsafe path: {name!r}")
    return member


def inspect_wheel(
    wheel: Path,
) -> tuple[str, str, dict[str, tuple[str, str]], list[zipfile.ZipInfo]]:
    try:
        archive = zipfile.ZipFile(wheel)
    except (OSError, zipfile.BadZipFile) as exc:
        raise InstallError(f"cannot open wheel: {exc}") from exc
    with archive:
        members = archive.infolist()
        for item in members:
            member = _safe_member(item.filename)
            mode = item.external_attr >> 16
            file_type = stat.S_IFMT(mode)
            if file_type == stat.S_IFLNK:
                raise InstallError(f"wheel contains a symlink: {member}")
            if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise InstallError(f"wheel contains a special file: {member}")

        metadata_items = [item for item in members if item.filename.endswith(".dist-info/METADATA")]
        entry_items = [
            item for item in members if item.filename.endswith(".dist-info/entry_points.txt")
        ]
        if len(metadata_items) != 1 or len(entry_items) != 1:
            raise InstallError("wheel must contain exactly one METADATA and entry_points.txt")

        metadata = BytesParser().parsebytes(archive.read(metadata_items[0]))
        project = metadata.get("Name", "")
        version = metadata.get("Version", "")
        if project.lower().replace("_", "-") != EXPECTED_PROJECT:
            raise InstallError("wheel project name is not haprion")
        if not VERSION_PATTERN.fullmatch(version):
            raise InstallError("wheel contains an invalid project version")

        parser = configparser.ConfigParser(interpolation=None)
        try:
            parser.read_string(archive.read(entry_items[0]).decode("utf-8"))
        except (UnicodeDecodeError, configparser.Error) as exc:
            raise InstallError(f"invalid wheel entry points: {exc}") from exc
        if set(parser.sections()) != {"console_scripts"}:
            raise InstallError("wheel may contain only console_scripts entry points")
        scripts: dict[str, tuple[str, str]] = {}
        for name, target in parser.items("console_scripts"):
            match = ENTRY_POINT_PATTERN.fullmatch(target.strip())
            if not SCRIPT_NAME_PATTERN.fullmatch(name) or match is None:
                raise InstallError(f"invalid console entry point: {name}={target}")
            scripts[name] = (match.group("module"), match.group("callable"))
        if not scripts:
            raise InstallError("wheel contains no console entry points")
        return project, version, scripts, members


def inspect_engine_api(wheel: Path) -> int:
    """Read the engine's compatibility level without importing untrusted wheel code.

    A wheel without the file is refused: the compatibility check could only
    report it as older than every UI, so it is no release to install.
    """

    member = "haprion/compatibility.json"
    try:
        with zipfile.ZipFile(wheel) as archive:
            if member not in archive.namelist():
                raise InstallError("wheel carries no engine compatibility metadata")
            document = json.loads(archive.read(member))
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise InstallError(f"invalid engine compatibility metadata: {exc}") from exc
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != 1
        or type(document.get("engine_api")) is not int
        or document["engine_api"] < 1
    ):
        raise InstallError("invalid engine compatibility metadata")
    return int(document["engine_api"])


def _write_launchers(
    bin_dir: Path,
    lib_dir: Path,
    python: Path,
    scripts: dict[str, tuple[str, str]],
) -> None:
    bin_dir.mkdir(mode=0o755)
    for name, (module, callable_name) in scripts.items():
        launcher = bin_dir / name
        launcher.write_text(
            f"#!{python} -I\n"
            "import sys\n"
            f"sys.path.insert(0, {str(lib_dir)!r})\n"
            f"from {module} import {callable_name}\n"
            f"raise SystemExit({callable_name}())\n",
            encoding="utf-8",
        )
        launcher.chmod(0o755)


def _freeze_tree(root: Path, *, owner_root: bool) -> None:
    paths = [root, *file_state.rglob(root)]
    for path in paths:
        if file_state.is_symlink(path):
            raise InstallError(f"installed release unexpectedly contains a symlink: {path}")
        if owner_root:
            os.chown(path, 0, 0, follow_symlinks=False)
        if file_state.is_dir(path) or path.parent.name == "bin":
            path.chmod(0o555)
        else:
            path.chmod(0o444)


def _verify_imports(python: Path, lib_dir: Path, modules: set[str]) -> None:
    imports = ";".join(f"__import__({module!r})" for module in sorted(modules))
    code = f"import sys;sys.path.insert(0,{str(lib_dir)!r});{imports}"
    try:
        subprocess.run(  # noqa: S603 - validated absolute interpreter and import names
            [str(python), "-I", "-c", code],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InstallError(f"installed package import verification failed: {exc}") from exc


def _verify_configuration(
    python: Path, lib_dir: Path, policy: Path | None, *, release_id: str, secure: bool
) -> None:
    """Whether the release about to be current reads the configuration in force.

    A newer release may have written a field an older one refuses - the cluster
    file's `vrrp_router_id` - and going back with apt switched `current` without
    asking: the helpers then answered CONFIG and the poller, the worker and the
    CLI stood still (review 26-10-24, 11-03). The release's own reader decides,
    as `haprion-rollback` does for the interface, and any exception is a
    refusal. Asked only where a policy exists: a first installation has none.
    """

    if policy is None or not file_state.exists(policy):
        return
    options = "" if secure else ", require_secure=False"
    code = (
        "import sys;sys.path.insert(0,sys.argv[1]);from pathlib import Path;"
        "from haprion.config import load_policy, load_runtime_config;"
        f"load_runtime_config(load_policy(Path(sys.argv[2]){options}){options})"
    )
    try:
        completed = subprocess.run(  # noqa: S603 - validated absolute interpreter, fixed code
            [str(python), "-I", "-c", code, str(lib_dir), str(policy)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InstallError(
            f"release {release_id} could not be asked to read {policy}: {exc}"
        ) from exc
    if completed.returncode != 0:
        said = (completed.stderr.strip().splitlines() or ["no reason given"])[-1]
        raise InstallError(
            f"release {release_id} cannot read the configuration in force ({said}); "
            "current is not moved. Configuration follows the same expand/contract rule as "
            f"the schema: a key release {release_id} does not know has to be removed before "
            "it can become current"
        )


#
# Run in the release about to be current, which counts what is stored and asks
# itself what it reads: the one command `haprion-rollback` and
# `update-platform-release` run too (`haprion.stored_documents`). Here it is
# also asked the command line's own files, and the database's saved changes
# where the interface's database is.
#
STORED_DOCUMENTS = (
    "import sys;sys.path.insert(0,sys.argv[1]);"
    "from haprion.stored_documents import main;raise SystemExit(main(sys.argv[2:]))"
)
STORED_DOCUMENTS_SECONDS = 900


def _verdict(returncode: int, lines: list[str]) -> str:
    """What the command says, by its last line and its code together.

    Python ends with 1 on a crash as well, so a code that the command did not
    give with its own word is no answer: it is `unasked`.
    """

    outcome = (
        lines[-1].removeprefix("outcome: ") if lines and lines[-1].startswith("outcome: ") else ""
    )
    if returncode == 0 and outcome in {"ok", "partly", "skipped"}:
        return "asked"
    if returncode == 1 and outcome == "refused":
        return "refused"
    if returncode == 2 and outcome == "policy":
        return "policy"
    return "unasked"


def _verify_objects(
    python: Path,
    lib_dir: Path,
    policy: Path | None,
    *,
    release_id: str,
    secure: bool,
    running_lib: Path | None = None,
    running_name: str = "",
    ask_with: Sequence[str] = (),
) -> None:
    """Whether the release about to be current reads every document that is stored.

    The same question as for the configuration, and for the same reason: a
    field a newer release added to an object (`waf.observe`), to the cluster
    settings or to a file the command line keeps (a path list, a blocklist, a
    profile, a BMC's account) is refused by an older release's reader, which then
    cannot publish the cluster or run the helper. The release counts what the
    committed trees, the command line's files and the database's saved changes
    hold, and asks its own readers; a document the release now running refuses
    too is named and does not hold it back. A saved change is the command line's
    to publish and only named; a database that does not answer is a note, not a
    stop, since the command line needs nothing the interface keeps. Drafts are the
    interface's and are asked by its update and rollback. Where no policy exists,
    or a cluster could not be read, that is printed, never taken for a clean
    answer.

    `ask_with` is a seam for the tests: the command's own options (the
    directories it reads, the database's admin file); the installation's are the
    command's defaults.
    """

    if policy is None:
        print("install-release: skipped  no runtime policy: nothing stored was asked")
        return
    command = [
        str(python),
        "-I",
        "-c",
        STORED_DOCUMENTS,
        str(lib_dir),
        "check",
        "--target-python",
        str(python),
        "--target-path",
        str(lib_dir),
        "--target-name",
        f"release {release_id}",
        "--counter-name",
        f"release {release_id}",
        "--policy",
        str(policy),
        "--secure" if secure else "--plain",
        "--cli",
        "--rows-from-database",
        *ask_with,
    ]
    if running_lib is not None:
        command += [
            "--running-python",
            str(python),
            "--running-path",
            str(running_lib),
            "--running-name",
            running_name or "the release that runs now",
        ]
    try:
        completed = subprocess.run(  # noqa: S603 - validated absolute interpreter, fixed code
            command,
            capture_output=True,
            text=True,
            timeout=STORED_DOCUMENTS_SECONDS,
            check=False,
            cwd="/",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise InstallError(
            f"release {release_id} could not be asked to read the stored documents: {exc}"
        ) from exc
    lines = completed.stdout.splitlines()
    verdict = _verdict(completed.returncode, lines)
    #
    # What stands in the error is not printed twice, and the word the command
    # ends on is for programs.
    #
    held = [
        line
        for line in lines
        if line.startswith("refused ") and not line.startswith("refused by both")
    ]
    for line in lines:
        if line not in held and not line.startswith("outcome: "):
            print(f"install-release: {line}")
    if verdict == "asked":
        return
    said = "; ".join(held or [line for line in lines if line.startswith("could not be asked")])
    if verdict == "refused":
        raise InstallError(
            f"release {release_id} cannot read the stored documents ({said}); current is not "
            "moved. What a cluster's committed files hold (an object, the network, the settings, "
            "the reservations, the copy of the path lists) is to be corrected and published. A "
            "list, a profile or a BMC (its account goes with it) is to be removed, and a state "
            "file moved aside; or the release that runs stays. The manual's CLI rollback says "
            "which applies to each"
        )
    if verdict == "policy":
        raise InstallError(
            f"release {release_id} cannot read the runtime policy in force ({said}); current is "
            f"not moved. What it refuses is to be removed from the policy before release "
            f"{release_id} can become current"
        )
    detail = said or (completed.stderr.strip().splitlines() or [f"code {completed.returncode}"])[-1]
    raise InstallError(
        f"release {release_id} could not be asked about the stored documents ({detail}); "
        "current is not moved"
    )


def _verify_node_package(
    python: Path, lib_dir: Path, package: Path, expected: str
) -> dict[str, str]:
    """Verify the node package with the release's own verifier; answer its version and commit.

    The wheel just extracted is the code that will later send this package to a
    restored node, so it is also the code that judges it now - one verifier,
    not a second copy in this installer.
    """

    code = (
        "import json,sys;"
        f"sys.path.insert(0,{str(lib_dir)!r});"
        "from pathlib import Path;"
        "from haprion.node_package import verify_package;"
        "facts=verify_package(Path(sys.argv[1]),sys.argv[2]);"
        "print(json.dumps({'version':facts.version,'commit':facts.commit}))"
    )
    try:
        completed = subprocess.run(  # noqa: S603 - validated interpreter, fixed code
            [str(python), "-I", "-c", code, str(package), expected],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
        facts = json.loads(completed.stdout)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip().splitlines()[-1:] or ["no detail"]
        raise InstallError(f"node package verification failed: {detail[0]}") from exc
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        raise InstallError(f"node package verification failed: {exc}") from exc
    return {
        "version": str(facts["version"]),
        "commit": str(facts["commit"]),
        "sha256": expected,
    }


def _verify_carried_package(
    python: Path, lib_dir: Path, module: str, label: str, package: Path, expected: str
) -> dict[str, str]:
    """Verify a carried package with the release's own verifier; answer its version."""

    code = (
        "import json,sys;"
        f"sys.path.insert(0,{str(lib_dir)!r});"
        "from pathlib import Path;"
        f"from haprion.{module} import verify_package;"
        "version,_=verify_package(Path(sys.argv[1]),sys.argv[2]);"
        "print(json.dumps({'version':version}))"
    )
    try:
        completed = subprocess.run(  # noqa: S603 - validated interpreter, fixed code
            [str(python), "-I", "-c", code, str(package), expected],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        facts = json.loads(completed.stdout)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").strip().splitlines()[-1:] or ["no detail"]
        raise InstallError(f"{label} verification failed: {detail[0]}") from exc
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        raise InstallError(f"{label} verification failed: {exc}") from exc
    return {"version": str(facts["version"]), "sha256": expected}


def _checked_package(path: Path | None, sha256: str | None, label: str) -> Path | None:
    """A package path and digest given together, the file a regular one with that digest."""

    if (path is None) != (sha256 is None):
        raise InstallError(f"a {label} needs both its path and its SHA-256")
    if path is None:
        return None
    path = require_safe_absolute_path(path, label=f"{label} path")
    if not file_state.is_file(path) or file_state.is_symlink(path):
        raise InstallError(f"{label} must be a regular non-symlink file")
    if not SHA256_PATTERN.fullmatch(sha256 or ""):
        raise InstallError(f"{label} SHA-256 must be 64 lowercase hexadecimal characters")
    if sha256_file(path) != sha256:
        raise InstallError(f"{label} SHA-256 does not match the expected value")
    return path


def install_release(
    *,
    wheel: Path,
    expected_sha256: str,
    target: Path,
    python: Path,
    require_root: bool = True,
    keep: int = DEFAULT_KEEP,
    node_package: Path | None = None,
    node_package_sha256: str | None = None,
    waf_engine_package: Path | None = None,
    waf_engine_package_sha256: str | None = None,
    vpatch_engine_package: Path | None = None,
    vpatch_engine_package_sha256: str | None = None,
    keyring_package: Path | None = None,
    keyring_package_sha256: str | None = None,
    policy: Path | None = None,
) -> str:
    if require_root and os.geteuid() != 0:
        raise InstallError("installer must run as root")
    if keep < 2:
        raise InstallError("at least two releases must be kept: the new one and its predecessor")
    if not SHA256_PATTERN.fullmatch(expected_sha256):
        raise InstallError("expected SHA-256 must be 64 lowercase hexadecimal characters")
    wheel = require_safe_absolute_path(wheel, label="wheel path")
    target = require_safe_absolute_path(target, label="installation target")
    if not file_state.is_file(wheel) or file_state.is_symlink(wheel):
        raise InstallError("wheel must be a regular non-symlink file")
    actual_sha256 = sha256_file(wheel)
    if actual_sha256 != expected_sha256:
        raise InstallError("wheel SHA-256 does not match the expected value")
    #
    # The node package built from the same commit (B180, B266). A node restore
    # installs exactly this one, so a CLI rollback takes the package back with
    # it. Optional, so a wheel installed without one stays installable for
    # rollback; a release without one refuses to restore a node and says why.
    #
    node_package = _checked_package(node_package, node_package_sha256, "node package")
    #
    # The WAF engine package, on the same terms: a node restored to a new VM
    # gets it when its archive shows it ran the engine.
    #
    waf_engine_package = _checked_package(
        waf_engine_package, waf_engine_package_sha256, "WAF engine package"
    )
    vpatch_engine_package = _checked_package(
        vpatch_engine_package, vpatch_engine_package_sha256, "virtual patching engine package"
    )
    keyring_package = _checked_package(
        keyring_package, keyring_package_sha256, "repository key package"
    )

    runtime = inspect_runtime(python)
    project, version, scripts, _ = inspect_wheel(wheel)
    engine_api = inspect_engine_api(wheel)
    release_id = f"{version}-{actual_sha256[:12]}"
    releases = target / "releases"
    final_release = releases / release_id

    target.mkdir(mode=0o755, parents=True, exist_ok=True)
    releases.mkdir(mode=0o755, exist_ok=True)
    for directory in (target, releases):
        if file_state.is_symlink(directory) or not file_state.is_dir(directory):
            raise InstallError(f"installation path is not a real directory: {directory}")
        if require_root:
            os.chown(directory, 0, 0)
        directory.chmod(0o755)

    if file_state.exists(final_release):
        try:
            installed = json.loads((final_release / "INSTALLATION.json").read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise InstallError(f"existing release cannot be verified: {exc}") from exc
        if installed.get("wheel_sha256") != actual_sha256:
            raise InstallError("existing release ID has different installation metadata")
        for record, label, wanted in (
            ("node_package", "node package", node_package_sha256),
            ("waf_engine_package", "WAF engine package", waf_engine_package_sha256),
            (
                "vpatch_engine_package",
                "virtual patching engine package",
                vpatch_engine_package_sha256,
            ),
            ("keyring_package", "repository key package", keyring_package_sha256),
        ):
            carried = (installed.get(record) or {}).get("sha256")
            if carried != wanted:
                raise InstallError(
                    "this release is already installed with "
                    + (f"{label} {carried[:12]}" if carried else f"no {label}")
                    + "; a release is not changed in place"
                )
    else:
        staging = Path(tempfile.mkdtemp(prefix=f".{release_id}.", dir=releases))
        try:
            lib_dir = staging / "lib"
            with zipfile.ZipFile(wheel) as archive:
                archive.extractall(lib_dir)
            _write_launchers(staging / "bin", final_release / "lib", python, scripts)
            package_facts = None
            if node_package is not None and node_package_sha256 is not None:
                package_facts = _verify_node_package(
                    python, lib_dir, node_package, node_package_sha256
                )
                shutil.copyfile(node_package, staging / NODE_PACKAGE_NAME)
            engine_facts = None
            if waf_engine_package is not None and waf_engine_package_sha256 is not None:
                engine_facts = _verify_carried_package(
                    python,
                    lib_dir,
                    "waf_engine_package",
                    "WAF engine package",
                    waf_engine_package,
                    waf_engine_package_sha256,
                )
                shutil.copyfile(waf_engine_package, staging / WAF_ENGINE_PACKAGE_NAME)
            vpatch_facts = None
            if vpatch_engine_package is not None and vpatch_engine_package_sha256 is not None:
                vpatch_facts = _verify_carried_package(
                    python,
                    lib_dir,
                    "vpatch_engine_package",
                    "virtual patching engine package",
                    vpatch_engine_package,
                    vpatch_engine_package_sha256,
                )
                shutil.copyfile(vpatch_engine_package, staging / VPATCH_ENGINE_PACKAGE_NAME)
            keyring_facts = None
            if keyring_package is not None and keyring_package_sha256 is not None:
                keyring_facts = _verify_carried_package(
                    python,
                    lib_dir,
                    "keyring_package",
                    "repository key package",
                    keyring_package,
                    keyring_package_sha256,
                )
                shutil.copyfile(keyring_package, staging / KEYRING_PACKAGE_NAME)
            installation = {
                "project": project,
                "version": version,
                "release_id": release_id,
                "wheel_sha256": actual_sha256,
                "python": runtime["python"],
                "pyyaml": runtime["pyyaml"],
                "pynacl": runtime["pynacl"],
                "psycopg": runtime["psycopg"],
                "entry_points": sorted(scripts),
                "engine_api": engine_api,
            }
            if package_facts is not None:
                installation["node_package"] = {"file": NODE_PACKAGE_NAME, **package_facts}
            if engine_facts is not None:
                installation["waf_engine_package"] = {
                    "file": WAF_ENGINE_PACKAGE_NAME,
                    **engine_facts,
                }
            if vpatch_facts is not None:
                installation["vpatch_engine_package"] = {
                    "file": VPATCH_ENGINE_PACKAGE_NAME,
                    **vpatch_facts,
                }
            if keyring_facts is not None:
                installation["keyring_package"] = {"file": KEYRING_PACKAGE_NAME, **keyring_facts}
            (staging / "INSTALLATION.json").write_text(
                json.dumps(installation, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            _verify_imports(python, lib_dir, {module for module, _ in scripts.values()})
            _freeze_tree(staging, owner_root=require_root)
            staging.rename(final_release)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise

    _verify_configuration(
        python, final_release / "lib", policy, release_id=release_id, secure=require_root
    )
    current = target / "current"
    if file_state.exists(current) and not file_state.is_symlink(current):
        raise InstallError("current exists but is not a symlink")
    running_lib = current.resolve() / "lib" if file_state.is_symlink(current) else None
    _verify_objects(
        python,
        final_release / "lib",
        policy,
        release_id=release_id,
        secure=require_root,
        running_lib=running_lib
        if running_lib is not None and file_state.is_dir(running_lib)
        else None,
        running_name=current.resolve().name if file_state.is_symlink(current) else "",
    )
    previous_id = Path(os.readlink(current)).name if file_state.is_symlink(current) else None
    temporary_link = target / f".current.{os.getpid()}"
    try:
        temporary_link.symlink_to(Path("releases") / release_id)
        temporary_link.replace(current)
    finally:
        temporary_link.unlink(missing_ok=True)
    if require_root:
        os.lchown(current, 0, 0)
    #
    # Only now, after the link moved: a new release has been added, and a
    # failed activation is exactly when nothing may be removed.
    #
    prune_releases(releases, keep=keep, always={release_id, previous_id})
    return release_id


def prune_releases(releases: Path, *, keep: int, always: set[str | None]) -> list[str]:
    """Remove all but the `keep` newest release directories; answer what went.

    Newest by modification time, not by name: a release id ends in a commit
    hash, which sorts alphabetically and says nothing about when it was built.
    Names in `always` stay whatever their age. A directory that cannot be
    removed is left and reported, never fatal - the release is installed.
    """

    candidates = sorted(
        (
            path
            for path in releases.iterdir()
            if file_state.is_dir(path) and not path.name.startswith(".")
        ),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    removed: list[str] = []
    for path in candidates[keep:]:
        if path.name in always:
            continue
        try:
            for directory in [path, *(p for p in file_state.rglob(path) if file_state.is_dir(p))]:
                directory.chmod(0o700)
            shutil.rmtree(path)
        except OSError as exc:
            print(f"install-release: WARNING: could not remove {path}: {exc}", file=sys.stderr)
            continue
        removed.append(path.name)
    return removed


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Install a hash-verified wheel under /opt/haprion")
    parser.add_argument("--wheel", required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument(
        "--node-package",
        type=Path,
        help="the node package built from the same commit (tools/node-package.py build)",
    )
    parser.add_argument("--node-package-sha256")
    parser.add_argument(
        "--waf-engine-package",
        type=Path,
        help="the WAF engine package (tools/build-coraza-package.py) for restored nodes",
    )
    parser.add_argument("--waf-engine-package-sha256")
    parser.add_argument(
        "--vpatch-engine-package",
        type=Path,
        help="the virtual patching engine package (tools/build-coraza-package.py) for restored nodes",
    )
    parser.add_argument("--vpatch-engine-package-sha256")
    parser.add_argument(
        "--keyring-package",
        type=Path,
        help="the repository key package (tools/build-keyring-package.py) for restored nodes",
    )
    parser.add_argument("--keyring-package-sha256")
    parser.add_argument("--target", type=Path, default=DEFAULT_TARGET)
    parser.add_argument("--python", type=Path, default=DEFAULT_PYTHON)
    parser.add_argument(
        "--keep",
        type=int,
        default=DEFAULT_KEEP,
        help=f"releases left on disk after activation (default {DEFAULT_KEEP}; "
        "the new release and its predecessor always stay)",
    )
    return parser.parse_args(argv)


def _say_how_the_package_is_finished(target: Path) -> None:
    """What stands after a refusal inside a package's install script, and the way on.

    The package is unpacked and not configured: its files stand beside the
    release that is still current. `dpkg --configure -a` runs the activation
    again once the cause is gone; the package that was installed before, put
    in again, is the way to stay.
    """

    if not os.environ.get("DPKG_MAINTSCRIPT_PACKAGE"):
        return
    current = target / "current"
    stays = Path(os.readlink(current)).name if file_state.is_symlink(current) else None
    said = "install-release: the package is unpacked and not configured"
    if stays:
        said += f", and {stays} is still current"
    said += ". When what is said above is corrected: sudo dpkg --configure -a."
    if stays:
        said += " To stay on the release that was installed, install its package again."
    print(said, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        release_id = install_release(
            wheel=args.wheel,
            expected_sha256=args.sha256,
            target=args.target,
            python=args.python,
            keep=args.keep,
            node_package=args.node_package,
            node_package_sha256=args.node_package_sha256,
            waf_engine_package=args.waf_engine_package,
            waf_engine_package_sha256=args.waf_engine_package_sha256,
            vpatch_engine_package=args.vpatch_engine_package,
            vpatch_engine_package_sha256=args.vpatch_engine_package_sha256,
            keyring_package=args.keyring_package,
            keyring_package_sha256=args.keyring_package_sha256,
            policy=DEFAULT_POLICY,
        )
    except InstallError as exc:
        print(f"install-release: ERROR: {exc}", file=sys.stderr)
        _say_how_the_package_is_finished(args.target)
        return 1
    print(f"Installed Haprion release: {release_id}")
    print(f"Current: {args.target / 'current'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
