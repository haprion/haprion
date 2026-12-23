"""CrowdSec's virtual patches: from their Hub to one file the nodes' engine reads (B628).

The Hub is served as CrowdSec's own client reads it: an index with the version
and the SHA-256 of every file, and the files. So a pass asks for the index, with
the name the server gave the one it last worked through, and fetches only the
files whose sum it does not have. A file whose sum is not the index's is not used.
Nothing in the Hub is signed: its origin is the TLS certificate of the host.

The text is somebody else's, so nothing here reads it as rules. CrowdSec's own
converter does, in a sandbox without network, root or anything it can write
(`command`), and refuses every construction it does not know: one patch that
cannot be converted refuses the version whole. The same program then loads the
result in the engine the nodes run, behind the directives the generator puts
before it, and tries requests on it: ordinary ones, which no patch may stop, and
attacks, which their patches must.

There can be more than one source (B633), and a node has one file. So the
patches in force of all of them go through the converter and the engine once
more together (`together`): what reaches a node has always been loaded and
tried as the whole it is, and a patch two sources have is in it once.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from haprion import atomic_file, file_state, generate, http_answer, vpatch_store
from haprion.vpatch_store import CACHE, Patch, Rules

INDEX = ".index.json"
AUTHOR = "crowdsecurity"
CONVERTER = Path("/usr/lib/haprion-vpatch-spoa/convert")
#
# The index was 0.75 MB and a patch 1 KB in December 2026; the converter refuses
# a patch over 256 KiB and a collection over 2 000 itself.
#
MAX_INDEX = 16 * 1024 * 1024
MAX_FILE = 256 * 1024
MAX_PATCHES = 2000
TIMEOUT_SECONDS = 30
FETCHERS = 8
#
# 221 patches took 0.6 s and 90 MB on the build host.
#
RUNTIME_SECONDS = 60
MEMORY_MAX = "512M"
#
# A version with less than half the patches of the one in force is held.
#
SHRINK_FACTOR = 2

_PATCH = re.compile(r"crowdsecurity/vpatch-[A-Za-z0-9._-]{1,120}")
_PATH = re.compile(r"[a-z-]+/crowdsecurity/[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.yaml")
_SHA256 = re.compile(r"[0-9a-f]{64}")

Fetch = Callable[[str, int, str], http_answer.Answer]
"""An address, the most it may answer with, and the name the caller has of what is there."""
Convert = Callable[[Path], bytes]


class RulesError(Exception):
    """No new rules: `failure` is `source` when it did not answer as it should, `rules` when they were refused."""

    def __init__(self, failure: str, message: str) -> None:
        super().__init__(message)
        self.failure = failure


def fetch(url: str, limit: int, etag: str = "") -> http_answer.Answer:
    return http_answer.get(url, limit=limit, timeout=TIMEOUT_SECONDS, etag=etag)


# - what the index says ------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HubFile:
    """One of the Hub's files: where it is, and the sum its content has."""

    name: str
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Listing:
    version: str
    collection: HubFile
    patches: tuple[HubFile, ...]


def _hub_file(items: object, name: str) -> tuple[HubFile, str]:
    entry = items.get(name) if isinstance(items, Mapping) else None
    if not isinstance(entry, Mapping):
        raise RulesError("source", f"the Hub's index does not have {name}")
    version, path, versions = entry.get("version"), entry.get("path"), entry.get("versions")
    current = (
        versions.get(version)
        if isinstance(versions, Mapping) and isinstance(version, str)
        else None
    )
    sha256 = current.get("digest") if isinstance(current, Mapping) else None
    if (
        not isinstance(version, str)
        or not re.fullmatch(r"[0-9][0-9.]{0,31}", version)
        or not isinstance(path, str)
        or not _PATH.fullmatch(path)
        or not isinstance(sha256, str)
        or not _SHA256.fullmatch(sha256)
    ):
        raise RulesError("source", f"the Hub's index does not describe {name}")
    return HubFile(name=name, path=path, sha256=sha256), version


def listing(body: bytes, wanted_collection: str) -> Listing:
    """The collection as the index names it, and the patches in it.

    The collection also names CrowdSec's own base settings, which this engine
    has from the generator; the converter passes over the same names.
    """

    try:
        document = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise RulesError("source", "the Hub's index is not JSON") from exc
    if not isinstance(document, Mapping):
        raise RulesError("source", "the Hub's index does not have its shape")
    collection, version = _hub_file(document.get("collections"), wanted_collection)
    names = document["collections"][wanted_collection].get("appsec-rules")
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise RulesError("source", f"the Hub's index does not say what {wanted_collection} holds")
    wanted = [name for name in names if _PATCH.fullmatch(name)]
    if not wanted or len(wanted) > MAX_PATCHES:
        raise RulesError("rules", f"{wanted_collection} holds {len(wanted)} patches")
    return Listing(
        version=version,
        collection=collection,
        patches=tuple(_hub_file(document.get("appsec-rules"), name)[0] for name in wanted),
    )


# - fetching -----------------------------------------------------------------


def _have(cache: Path, sha256: str) -> bool:
    try:
        content = (cache / sha256).read_bytes()
    except FileNotFoundError:
        return False
    return hashlib.sha256(content).hexdigest() == sha256


def has_files_of(rules: Rules, cache: Path) -> bool:
    """Whether every patch's own file is still here, for the rules to be put together with others'."""

    return all(patch.source and _have(cache, patch.source) for patch in rules.patches)


def fetch_files(
    found: Listing, cache: Path, fetch: Fetch, url: str, *, keep: Collection[str] = ()
) -> None:
    """Every file of the listing in `cache`, by its sum: only the missing are fetched.

    What the listing does not name goes, but for the sums in `keep`: the files
    of a version in force or held, when this one may not be taken.
    """

    cache.mkdir(mode=0o755, exist_ok=True)
    wanted = {item.sha256: item for item in (found.collection, *found.patches)}

    def one(item: HubFile) -> None:
        body = _asked(fetch, url, item.path, MAX_FILE).body
        if hashlib.sha256(body).hexdigest() != item.sha256:
            raise RulesError("source", f"{item.path} is not the file the Hub's index names")
        atomic_file.write(cache / item.sha256, body, mode=0o644)

    missing = [item for item in wanted.values() if not _have(cache, item.sha256)]
    with ThreadPoolExecutor(max_workers=FETCHERS) as pool:
        waiting = [pool.submit(one, item) for item in missing]
        try:
            for future in waiting:
                future.result()
        except BaseException:
            pool.shutdown(cancel_futures=True)
            raise
    for path in cache.iterdir():
        if path.name not in wanted and path.name not in keep:
            path.unlink()


def _asked(fetch: Fetch, url: str, path: str, limit: int, etag: str = "") -> http_answer.Answer:
    try:
        answer = fetch(url + path, limit, etag)
    except http_answer.NotAnsweredError as exc:
        raise RulesError("source", str(exc)) from exc
    if len(answer.body) > limit:
        raise RulesError("source", f"{path} is larger than {limit // 1024} KiB")
    return answer


def fetch_index(fetch: Fetch, url: str, etag: str) -> http_answer.Answer:
    return _asked(fetch, url, INDEX, MAX_INDEX, etag)


# - the requests the rules are tried on --------------------------------------

_BROWSER = (
    ("host", "app.example.com"),
    (
        "user-agent",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
    ),
    ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
    ("accept-language", "sv-SE,sv;q=0.9,en;q=0.8"),
    ("accept-encoding", "gzip, deflate, br"),
    ("cookie", "session=6f1c2a4e8d; theme=dark; consent=yes"),
)
_FORM = "application/x-www-form-urlencoded"
_MULTIPART = "----haprionprobe"
_UPLOAD = (
    f'--{_MULTIPART}\r\nContent-Disposition: form-data; name="title"\r\n\r\nMinutes\r\n'
    f'--{_MULTIPART}\r\nContent-Disposition: form-data; name="file"; filename="minutes.txt"\r\n'
    f"Content-Type: text/plain\r\n\r\nThe meeting began at 9.\r\n--{_MULTIPART}--\r\n"
)
_SOAP = (
    '<?xml version="1.0" encoding="utf-8"?><soap:Envelope '
    'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
    "<GetPrice><Item>Apples</Item></GetPrice></soap:Body></soap:Envelope>"
)


def _probe(
    name: str,
    method: str,
    target: str,
    body: str = "",
    content_type: str = "",
    *,
    headers: Sequence[tuple[str, str]] = (),
    patch: str = "",
) -> dict[str, Any]:
    sent = [*_BROWSER, *headers]
    if body:
        sent += [("content-type", content_type), ("content-length", str(len(body.encode())))]
    return {
        "name": name,
        "method": method,
        "target": target,
        "headers": [list(header) for header in sent],
        "body": body,
        "patch": patch,
    }


#
# Ordinary requests of the applications a proxy usually carries. One stopped here
# would be stopped for everybody the moment the rules reached the nodes. They are
# a floor and not a proof: what a version does to one particular application is
# what *log* and the exceptions are for.
#
PROBES: tuple[dict[str, Any], ...] = (
    _probe("start page", "GET", "/"),
    _probe("health check", "GET", "/health"),
    _probe("script", "GET", "/static/js/app.min.js?v=1.4.2"),
    _probe("style sheet", "GET", "/assets/css/main.3f2a9c.css"),
    _probe("image", "GET", "/images/logo%20large.png"),
    _probe("favicon", "GET", "/favicon.ico"),
    _probe("robots", "GET", "/robots.txt"),
    _probe("certificate challenge", "GET", "/.well-known/acme-challenge/Zm9vYmFy"),
    _probe("openid configuration", "GET", "/.well-known/openid-configuration"),
    _probe("search", "GET", "/search?q=caf%C3%A9+%26+bar&page=2&sort=price-desc"),
    _probe("search with quotes", "GET", "/search?q=%22rock+%27n%27+roll%22"),
    _probe("report by date", "GET", "/reports?from=2026-01-01&to=2026-12-31&columns=id,name"),
    _probe(
        "sign-in redirect",
        "GET",
        "/oauth2/callback?code=4%2F0AbCdEf&state=xyz&redirect_uri=https%3A%2F%2Fapp.example.com%2F",
    ),
    _probe("sign-in page", "GET", "/login?next=%2Fdashboard"),
    _probe("sign-in", "POST", "/login", "username=anna&next=%2F&password=a%21%23", _FORM),
    _probe(
        "comment",
        "POST",
        "/comments",
        "text=Thanks%2C+that+works%21+See+https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&rating=5",
        _FORM,
    ),
    _probe("upload", "POST", "/files", _UPLOAD, f"multipart/form-data; boundary={_MULTIPART}"),
    _probe("api read", "GET", "/api/v1/users/42?include=groups&limit=100"),
    _probe(
        "api write",
        "POST",
        "/api/v1/orders",
        '{"customer":"Åsa Öberg","items":[{"sku":"A-1","count":2}],"note":"Ring först"}',
        "application/json",
    ),
    _probe("api change", "PUT", "/api/v1/users/42", '{"active":true}', "application/json"),
    _probe("api removal", "DELETE", "/api/v1/users/42"),
    _probe("preflight", "OPTIONS", "/api/v1/users", headers=(("origin", "https://example.com"),)),
    _probe(
        "graphql",
        "POST",
        "/graphql",
        '{"query":"query($id: ID!) { user(id: $id) { name email } }","variables":{"id":"42"}}',
        "application/json",
    ),
    _probe("soap", "POST", "/services/prices", _SOAP, "text/xml; charset=utf-8"),
    _probe(
        "websocket",
        "GET",
        "/socket.io/?EIO=4&transport=websocket",
        headers=(("connection", "Upgrade"), ("upgrade", "websocket")),
    ),
    _probe("basic sign-in", "GET", "/files/", headers=(("authorization", "Basic YW5uYTpwYXNz"),)),
    _probe("webdav", "PROPFIND", "/remote.php/dav/files/anna/", headers=(("depth", "1"),)),
    _probe("git", "GET", "/team/project.git/info/refs?service=git-upload-pack"),
    _probe("blog administration", "GET", "/wp-admin/edit.php?post_type=page"),
    _probe(
        "blog editing",
        "POST",
        "/wp-json/wp/v2/posts/7",
        '{"title":"News","content":"<p>We are <strong>open</strong> again.</p>"}',
        "application/json",
    ),
    _probe("webmail", "GET", "/owa/?realm=example.com&path=/mail/inbox"),
    #
    # Attacks, the first on any server and the second in a body, so a version
    # that converts and loads and stops nothing is not taken. The third is the
    # WordPress collection's. One is asked only of rules that have its patch.
    #
    _probe("environment file", "GET", "/.env", patch="vpatch-env-access"),
    _probe(
        "template injection in a body",
        "POST",
        "/template/aui/text-inline.vm",
        "label=freemarker.template.utility.Execute()).exec",
        _FORM,
        patch="vpatch-CVE-2023-22527",
    ),
    _probe(
        "SQL injection in a WordPress plugin",
        "POST",
        "/wp-admin/admin-ajax.php?action=um_get_members",
        "sorting=1%27+OR+%271%27%3D%271",
        _FORM,
        patch="vpatch-CVE-2024-1071",
    ),
)


def _base() -> str:
    return "\n".join((*generate.WAF_BASE, *generate.WAF_PARSE)) + "\n"


def prepared_by(converter: Path = CONVERTER) -> str:
    """What a version was worked through with: the converter, the directives and the requests.

    A new package or release that changes any of them works through the version
    in force again, though the Hub has not changed.
    """

    try:
        program = converter.read_bytes()
    except OSError as exc:
        raise RulesError(
            "rules",
            "the virtual patching engine is not installed on the manager: install the "
            "haprion-vpatch-spoa package",
        ) from exc
    seen = hashlib.sha256(program)
    seen.update(_base().encode("utf-8"))
    seen.update(json.dumps(PROBES, sort_keys=True).encode("utf-8"))
    return seen.hexdigest()


# - converting ---------------------------------------------------------------


def command(directory: Path, unit: str, converter: Path = CONVERTER) -> list[str]:
    """The converter's sandbox: an account of its own, no network, and only `directory` to read.

    The root is empty but for /usr and the directory, as the candidate check's
    is (`candidate_validation.sandbox_command`). It has nothing it can write:
    what it made comes back on its output.
    """

    properties = (
        "DynamicUser=yes",
        "NoNewPrivileges=yes",
        "PrivateDevices=yes",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectProc=invisible",
        "ProcSubset=pid",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictAddressFamilies=AF_UNIX",
        "IPAddressDeny=any",
        "TemporaryFileSystem=/:ro",
        "BindReadOnlyPaths=/usr",
        f"BindReadOnlyPaths={directory}:/source",
        f"RuntimeMaxSec={RUNTIME_SECONDS}",
        f"MemoryMax={MEMORY_MAX}",
        "MemorySwapMax=0",
        "TasksMax=32",
        "Environment=GOMAXPROCS=2",
    )
    asked = [
        "/usr/bin/systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--service-type=exec",
        f"--unit={unit}",
    ]
    for value in properties:
        asked += ["--property", value]
    return [*asked, str(converter), "prepare", "/source"]


def convert(directory: Path) -> bytes:
    """The converter's document for the source laid out in `directory`, or why there is none."""

    unit = f"haprion-vpatch-convert-{uuid.uuid4().hex}"
    try:
        finished = subprocess.run(  # noqa: S603 - argv is entirely constructed above
            command(directory, unit),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env={"PATH": "/usr/sbin:/usr/bin"},
            timeout=RUNTIME_SECONDS + 15,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RulesError("rules", "the new rules could not be converted in time") from exc
    except OSError as exc:
        raise RulesError("rules", f"the converter could not be started: {exc.strerror}") from exc
    if finished.returncode != 0:
        said = " ".join(finished.stderr.decode("utf-8", "replace").split())
        said = said.replace("/source/", "")
        raise RulesError("rules", f"the new rules were refused: {said[:400] or 'no reason given'}")
    return finished.stdout


def _lay_out(collection: bytes, patches: Mapping[str, Path], directory: Path) -> None:
    """The tree the converter reads, readable to its own account: `patches` by the Hub's names."""

    directory.chmod(0o755)
    rules = directory / "appsec-rules" / AUTHOR
    rules.mkdir(parents=True)
    for parent in (rules, rules.parent):
        parent.chmod(0o755)
    (directory / "collection.yaml").write_bytes(collection)
    for name, file in patches.items():
        shutil.copyfile(file, rules.parent / f"{name}.yaml")
    (directory / "base.conf").write_text(_base(), encoding="utf-8")
    (directory / "probes.json").write_text(json.dumps(PROBES), encoding="utf-8")
    for path in file_state.rglob(directory):
        if file_state.is_file(path):
            path.chmod(0o644)


def read_document(body: bytes, version: str) -> Rules:
    """The converter's document as rules, or why they are refused."""

    try:
        document = json.loads(body)
        conf, stopped, silent = document["conf"], document["stopped"], document["silent"]
        patches = vpatch_store.patches_of(document["index"])
    except (ValueError, KeyError, TypeError) as exc:
        raise RulesError("rules", f"the converter's answer cannot be used: {exc}") from exc
    if not isinstance(conf, str) or not isinstance(stopped, list) or not isinstance(silent, list):
        raise RulesError("rules", "the converter's answer does not have its shape")
    if len(conf.encode("utf-8")) > vpatch_store.MAX_BYTES or not patches:
        raise RulesError("rules", f"the new rules hold {len(patches)} patches")
    if stopped:
        first = stopped[0]
        by = first.get("patch") or f"rule {first.get('rule')}"
        raise RulesError(
            "rules",
            f"the new rules stop an ordinary request: {by} stopped the {first.get('probe')}",
        )
    if silent:
        raise RulesError("rules", f"the new rules let the attack {silent[0]} is for through")
    return Rules(version=version, conf=conf, patches=patches)


def _worked_through(
    collection: bytes,
    patches: Mapping[str, Path],
    version: str,
    state_directory: Path,
    convert: Convert,
) -> Rules:
    """The patches converted, loaded and tried; each named by the sum its file is kept under."""

    for left in file_state.glob(state_directory, ".source-*"):  # a pass that was killed
        shutil.rmtree(left)
    with tempfile.TemporaryDirectory(prefix=".source-", dir=state_directory) as name:
        directory = Path(name)
        _lay_out(collection, patches, directory)
        rules = read_document(convert(directory), version)
    return replace(
        rules,
        patches=tuple(
            replace(patch, source=file.name)
            if (file := patches.get(f"{AUTHOR}/{patch.name}")) is not None
            else patch
            for patch in rules.patches
        ),
    )


def prepare(
    found: Listing,
    state_directory: Path,
    *,
    url: str,
    fetch: Fetch,
    convert: Convert,
    keep: Collection[str] = (),
) -> Rules:
    """The listing's rules, fetched, converted, loaded and tried."""

    cache = state_directory / CACHE
    fetch_files(found, cache, fetch, url, keep=keep)
    return _worked_through(
        (cache / found.collection.sha256).read_bytes(),
        {item.name: cache / item.sha256 for item in found.patches},
        found.version,
        state_directory,
        convert,
    )


# - more than one source -----------------------------------------------------


@dataclass(frozen=True, slots=True)
class Part:
    """One source's rules in force, and where their files are."""

    rules: Rules
    cache: Path


def union(parts: Sequence[Part]) -> dict[str, tuple[Patch, Path]]:
    """Each patch once, with its file: the first part that has the name wins."""

    found: dict[str, tuple[Patch, Path]] = {}
    for part in parts:
        for patch in part.rules.patches:
            found.setdefault(patch.name, (patch, part.cache / patch.source))
    return found


def version_of(parts: Sequence[Part]) -> str:
    return "+".join(part.rules.version for part in parts)[:64]


def together(parts: Sequence[Part], state_directory: Path, *, convert: Convert) -> Rules:
    """The parts' patches as one version, converted, loaded and tried as a whole.

    From the files each part was taken with, or not at all: one that was
    changed on the disk since would be sent under the sum of the one it was.
    """

    if not all(has_files_of(part.rules, part.cache) for part in parts):
        raise RulesError(
            "rules", "a source's files are not the ones it was taken with; they are fetched again"
        )
    patches = {f"{AUTHOR}/{name}": file for name, (_, file) in union(parts).items()}
    if len(patches) > MAX_PATCHES:
        raise RulesError("rules", f"the sources hold {len(patches)} patches together")
    collection = "appsec-rules:\n" + "".join(f"  - {name}\n" for name in patches)
    return _worked_through(
        collection.encode("ascii"), patches, version_of(parts), state_directory, convert
    )


def shrank(had: int, new: Rules) -> bool:
    """Whether the new version has less than half of the `had` patches in force."""

    return len(new.patches) * SHRINK_FACTOR < had
