"""The interface's nginx site, rendered as step 05 renders it and checked by nginx.

Nothing ran the template through `nginx -t` before an installation did, so a
directive in the wrong context was found by step 05 on a manager (added with
the sign-in limit, B305). Skipped where nginx is not installed; the gate's
machine has it. The site needs nginx 1.25.1 or newer (`http2 on;`), which the
supported distributions ship (Ubuntu 26.04, Debian 13); the check is skipped on
an older one, such as Ubuntu 24.04's 1.24, rather than failing on a version the
product does not run on.
"""

from __future__ import annotations

import base64
import contextlib
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from collections.abc import Callable, Iterator
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock

from haprion import cert_receiver
from tests.spawned import free_port

TEMPLATE = Path(__file__).resolve().parents[1] / "install" / "platform" / "examples"
NGINX = shutil.which("nginx") or "/usr/sbin/nginx"
#
# `http2 on;`, the form the site uses: older versions know only `listen ... http2`.
#
NGINX_MINIMUM = (1, 25, 1)


def nginx_version() -> tuple[int, ...] | None:
    answer = subprocess.run(  # fixed binary
        [NGINX, "-v"], capture_output=True, text=True, check=False
    )
    found = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", answer.stderr + answer.stdout)
    return tuple(int(part) for part in found.groups()) if found else None


# Starts of nginx before a lost port is a failure (see `serving`).
STARTS = 5


@contextlib.contextmanager
def serving(test: unittest.TestCase, root: Path, config: Callable[[int], str]) -> Iterator[int]:
    """A running nginx on a port of its own, given `config(port)` as its nginx.conf.

    A port free_port() found is free only until it is let go, and another test
    process can take it first. nginx then tries to bind for 2.5 s and stops
    with `Address already in use` (measured 26-11-14) - and in those seconds
    whoever took the port answers the test's requests. Its pid file is written
    only once it listens, so that is the sign it is up; a start that lost its
    port is made again on a new one, and any other stop fails with what nginx
    said. The configuration must name `{root}/nginx.pid` as its pid file.
    """

    said = ""
    for _ in range(STARTS):
        port = free_port()
        (root / "nginx.conf").write_text(config(port))
        pid = root / "nginx.pid"
        pid.unlink(missing_ok=True)
        with (root / "nginx.out").open("wb") as written:
            server = subprocess.Popen(  # fixed binary, a file made by the test
                [NGINX, "-p", str(root), "-c", str(root / "nginx.conf"), "-g", "daemon off;"],
                stdout=subprocess.DEVNULL,
                stderr=written,
            )
        try:
            deadline = time.monotonic() + 15
            while not pid.exists() and server.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            if pid.exists() and server.poll() is None:
                yield port
                return
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=5)
        said = (root / "nginx.out").read_text(errors="replace")
        if "Address already in use" not in said:
            break
    test.fail(f"nginx did not start:\n{said}")


class TheSiteParses(unittest.TestCase):
    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def render(self, root: Path) -> Path:
        key, cert = root / "tls.key", root / "tls.pem"
        subprocess.run(  # fixed argv, a throwaway pair for the check
            [
                "/usr/bin/openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
                "-subj", "/CN=mgr.example.com", "-keyout", str(key), "-out", str(cert),
            ],
            check=True,
            capture_output=True,
        )  # fmt: skip
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        for name, value in (("SERVER_NAME", "mgr.example.com"), ("TLS_CERT", str(cert))):
            site = site.replace(name, value)
        site = site.replace("TLS_KEY", str(key))
        #
        # The paths outside the site that a check opens, moved under the
        # throwaway root: nginx -t opens every log and include it names.
        #
        for snippet in (
            "haprion-real-ip.conf",
            "haprion-receivers.conf",
            "haprion-hsts.conf",
            "haprion-acme.conf",
        ):
            (root / snippet).write_text("")
            site = site.replace(f"/etc/nginx/snippets/{snippet}", str(root / snippet))
        # HSTS on, as `haprion-tls hsts on` writes it: the header parses where it is included.
        (root / "haprion-hsts.conf").write_text(
            'add_header Strict-Transport-Security "max-age=31536000" always;\n'
        )
        site = site.replace("/var/log/nginx/", f"{root}/")
        #
        # nginx -t binds what it listens on, which 80 and 443 are not to an
        # unprivileged check: free loopback ports instead, the IPv6 ones dropped.
        #
        for port in ("80", "443"):
            site = site.replace(f"    listen [::]:{port}", "    # listen [::]")
            site = site.replace(f"    listen {port}", f"    listen 127.0.0.1:{free_port()}")
        (root / "site.conf").write_text(site)
        conf = root / "nginx.conf"
        conf.write_text(
            f"pid {root}/nginx.pid;\n"
            f"error_log {root}/error.log;\n"
            "events {}\n"
            f"http {{\n  access_log {root}/access.log;\n  include {root}/site.conf;\n}}\n"
        )
        return conf

    def test_the_rendered_site_passes_nginx_t(self) -> None:
        version = nginx_version()
        if version is None or version < NGINX_MINIMUM:
            self.skipTest(f"nginx {version} is older than the site needs, 1.25.1")
        with tempfile.TemporaryDirectory() as raw:
            conf = self.render(Path(raw))
            checked = subprocess.run(  # fixed binary, a file made above
                [NGINX, "-t", "-q", "-p", raw, "-c", str(conf)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_only_a_sign_in_and_its_start_at_the_provider_are_limited(self) -> None:
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        self.assertIn("POST/login       $haprion_source;", site)
        self.assertIn("GET/login/oidc   $haprion_source;", site)
        self.assertNotIn("callback", site.split("map $request_method$uri")[1].split("}")[0])
        self.assertIn('default          "";', site)
        self.assertIn("limit_req zone=haprion_sign_in", site)

    def test_the_api_is_limited_per_client_as_the_application_counts_it(self) -> None:
        # V04: a host with a /64 has as many places as it likes under the whole address.
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        self.assertIn("limit_req_zone $haprion_source zone=haprion_api:", site)
        self.assertNotIn("limit_req_zone $binary_remote_addr", site)


class TheSignInLimitCountsAnIpv6SourceAsItsPrefix(unittest.TestCase):
    """Review 26-11-05, A06: the application counts a /64, so nginx must too -
    else a host with one rotates through its addresses and fills the hashing
    places with attempts that no limit has met. Asked of a running nginx with
    the site's own map and zone, the client address coming as a trusted proxy
    would give it."""

    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def directives(self) -> str:
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        found = [
            re.search(pattern, site, re.MULTILINE | re.DOTALL)
            for pattern in (
                r"^map \$binary_remote_addr \$haprion_source \{.*?^\}\n",
                r"^map \$request_method\$uri \$haprion_sign_in \{.*?^\}\n",
                r"^limit_req_zone \$haprion_sign_in [^\n]*\n",
            )
        ]
        self.assertNotIn(None, found, "the site has no per-prefix key for the sign-in limit")
        return "".join(match.group(0) for match in found if match)

    def test_one_prefix_is_one_bucket_and_an_ipv4_address_its_own(self) -> None:
        answers = self.limited(
            (
                "2001:db8::1",
                "2001:db8::2",
                "2001:db8::ffff:ffff:ffff:ffff",
                "2001:db8:0:1::1",
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.1",
            )
        )
        #                    first  same /64 same /64 other /64 v4     other v4 v4 again
        self.assertEqual(answers, [False, True, True, False, False, False, True])

    def test_an_ipv4_mapped_address_is_the_ipv4_address_it_carries(self) -> None:
        #
        # Review 26-11-05, AA02: a dual-stack proxy hands over `::ffff:a.b.c.d`.
        # Cut to its first 64 bits every such client is one bucket, so two
        # people signing in at once, or one attacker, shut out all of them. The
        # application counts the IPv4 address (access.py, api/caller.py).
        #
        answers = self.limited(
            (
                "::ffff:192.0.2.1",
                "::ffff:198.51.100.7",
                "192.0.2.1",
                "::ffff:192.0.2.2",
                "192.0.2.3",
                "::ffff:192.0.2.3",
            )
        )
        #                    first  other v4 same v4 other v4 other v4 same v4
        self.assertEqual(answers, [False, False, True, False, False, True])

    def limited(self, addresses: tuple[str, ...]) -> list[bool]:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            directives = self.directives()

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n  access_log off;\n{directives}"
                    "  set_real_ip_from 127.0.0.1;\n  real_ip_header X-Forwarded-For;\n"
                    f"  server {{\n    listen 127.0.0.1:{port};\n"
                    "    location = /login {\n"
                    "      limit_req zone=haprion_sign_in;\n"
                    f"      limit_req_status 429;\n      root {root};\n    }}\n  }}\n}}\n"
                )

            with serving(self, root, config) as port:
                # Not 429 is let through: the file is not there, so nginx says 404.
                return [self.post(port, address) == 429 for address in addresses]

    def post(self, port: int, address: str) -> int:
        for _ in range(50):
            try:
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("POST", "/login", headers={"X-Forwarded-For": address})
                status = connection.getresponse().status
                connection.close()
                return status
            except ConnectionRefusedError:
                time.sleep(0.1)
        self.fail("nginx did not listen")


LIB = Path(__file__).resolve().parents[1] / "install" / "lib.sh"


def acme_snippet(webroot: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # bash, the installation's own function
        [
            "/bin/bash",
            "-c",
            'set -Eeuo pipefail; source "$1"; acme_snippet "$2"',
            "_",
            str(LIB),
            webroot,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


class HttpChallengesAreServedOnPort80(unittest.TestCase):
    """26-11-14: the site's port-80 server serves the policy's webroot to Let's Encrypt, for any name.

    The port-80 server as the site has it, with the snippet step 05 and every
    update write, asked of a running nginx with another name than the
    manager's - the name a certificate is for, sent on by a cluster's rule.
    """

    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def ask(self, snippet: str, path: str) -> tuple[int, str, str]:
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        found = re.search(r"^server \{\n    listen 80;.*?^\}\n", site, re.M | re.S)
        assert found is not None
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "acme.conf").write_text(snippet.replace("WEBROOT", str(root / "webroot")))
            challenges = root / "webroot" / ".well-known" / "acme-challenge"
            challenges.mkdir(parents=True)
            (challenges / "token-1").write_text("proof\n")
            server = (
                found.group(0)
                .replace("    listen [::]:80;\n", "")
                .replace("/etc/nginx/snippets/haprion-acme.conf", str(root / "acme.conf"))
                .replace("SERVER_NAME", "mgr.example.com")
            )

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n  access_log off;\n"
                    f"{server.replace('listen 80;', f'listen 127.0.0.1:{port};')}}}\n"
                )

            with serving(self, root, config) as port:
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", path, headers={"Host": "www.example.org"})
                answer = connection.getresponse()
                result = (answer.status, answer.getheader("Location") or "", answer.read().decode())
                connection.close()
        return result

    def test_a_challenge_is_served_for_any_name_and_the_rest_goes_to_https(self) -> None:
        made = acme_snippet("/srv/acme-root")
        self.assertEqual(made.returncode, 0, made.stderr)
        snippet = made.stdout.replace("/srv/acme-root", "WEBROOT")

        self.assertEqual(
            self.ask(snippet, "/.well-known/acme-challenge/token-1")[::2], (200, "proof\n")
        )
        self.assertEqual(self.ask(snippet, "/login")[:2], (301, "https://www.example.org/login"))
        self.assertEqual(self.ask(snippet, "/.well-known/acme-challenge/none")[0], 404)

    def test_without_a_webroot_the_challenge_goes_to_https_as_everything_does(self) -> None:
        made = acme_snippet("")
        self.assertEqual(made.returncode, 0, made.stderr)
        self.assertNotIn("location", made.stdout)
        self.assertEqual(self.ask(made.stdout, "/.well-known/acme-challenge/token-1")[0], 301)

    def test_a_webroot_that_is_not_a_plain_path_is_refused(self) -> None:
        for webroot in (
            "relative/acme",
            "/var/www/acme; return 200",
            "/var/../etc",
            "/var/www/a b",
        ):
            with self.subTest(webroot=webroot):
                self.assertNotEqual(acme_snippet(webroot).returncode, 0)


class AStartThatLostItsPort(unittest.TestCase):
    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def test_is_made_again_on_a_new_port(self) -> None:
        """The race `serving` answers, made on purpose: the first port is held by another listener."""

        with tempfile.TemporaryDirectory() as raw, socket.socket() as held:
            root = Path(raw)
            held.bind(("127.0.0.1", 0))
            held.listen()
            taken = int(held.getsockname()[1])
            ports = iter([taken, free_port()])

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n  access_log off;\n  server {{\n    listen 127.0.0.1:{port};\n"
                    "    location = /up { return 204; }\n  }\n}\n"
                )

            with (
                mock.patch(f"{__name__}.free_port", side_effect=lambda: next(ports)),
                serving(self, root, config) as port,
            ):
                self.assertNotEqual(port, taken)
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", "/up")
                self.assertEqual(connection.getresponse().status, 204)
                connection.close()


class AReceiversSecretIsWhatNginxChecks(unittest.TestCase):
    """B306: nginx checks the receiver's `$y$` hash through crypt(3); this asks
    a running nginx rather than trusting that it does."""

    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def test_the_right_password_fetches_and_a_wrong_one_does_not(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "files").mkdir()
            (root / "files" / "fullchain.pem").write_text("material\n")
            hashed = cert_receiver.secret_hash("receiver password")
            (root / "receiver.htpasswd").write_text(f"192.0.2.9:{hashed}\n")

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n  access_log off;\n  server {{\n    listen 127.0.0.1:{port};\n"
                    f"    location /r/ {{\n      alias {root}/files/;\n"
                    '      auth_basic "192.0.2.9";\n'
                    f"      auth_basic_user_file {root}/receiver.htpasswd;\n    }}\n  }}\n}}\n"
                )

            with serving(self, root, config) as port:
                self.assertEqual(self.fetch(port, "receiver password"), 200)
                self.assertEqual(self.fetch(port, "not the password"), 401)

    def fetch(self, port: int, password: str) -> int:
        token = base64.b64encode(f"192.0.2.9:{password}".encode()).decode()
        for _ in range(50):
            try:
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request(
                    "GET", "/r/fullchain.pem", headers={"Authorization": f"Basic {token}"}
                )
                status = connection.getresponse().status
                connection.close()
                return status
            except ConnectionRefusedError:
                time.sleep(0.1)
        self.fail("nginx did not listen")


class AReceiversFetchIsLoggedForTheManagerToRead(unittest.TestCase):
    """B498: the site's own lines write a receiver's fetches to a log of their
    own, and `receiver_fetches` reads a 200 there as the fetch - asked of a
    running nginx, with the receiver's password, as a receiver fetches."""

    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def test_a_fetch_is_logged_and_read_and_nothing_else_is(self) -> None:
        from haprion import receiver_fetches

        site = (TEMPLATE / "haprion.nginx.example").read_text()
        mapped = re.search(r"^map \$uri \$haprion_receiver_fetch \{.*?^\}", site, re.M | re.S)
        logged = re.search(r"^\s*(access_log \S*haprion-receivers\S* .*;)$", site, re.M)
        self.assertIsNotNone(mapped)
        self.assertIsNotNone(logged)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "files").mkdir()
            (root / "files" / "fullchain.pem").write_text("material\n")
            (root / "manager-ui.pem").write_text("public\n")
            hashed = cert_receiver.secret_hash("receiver password")
            (root / "receiver.htpasswd").write_text(f"192.0.2.9:{hashed}\n")
            access = (logged.group(1) if logged else "").replace("/var/log/nginx/", f"{root}/")

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n{mapped.group(0) if mapped else ''}\n"
                    f"  server {{\n    listen 127.0.0.1:{port};\n    {access}\n"
                    f"    location {cert_receiver.HTTPS_PREFIX}/192.0.2.9/ {{\n"
                    f"      alias {root}/files/;\n"
                    '      auth_basic "192.0.2.9";\n'
                    f"      auth_basic_user_file {root}/receiver.htpasswd;\n    }}\n"
                    f"    location = {cert_receiver.HTTPS_PREFIX}/manager-ui.pem {{\n"
                    f"      alias {root}/manager-ui.pem;\n    }}\n  }}\n}}\n"
                )

            with serving(self, root, config) as port:
                self.assertEqual(self.get(port, "/certdist/192.0.2.9/fullchain.pem", "wrong"), 401)
                self.assertEqual(self.get(port, "/certdist/manager-ui.pem", None), 200)
                self.assertEqual(
                    self.get(port, "/certdist/192.0.2.9/fullchain.pem", "receiver password"), 200
                )
            lines = receiver_fetches.log_lines(root / "haprion-receivers.access.log")

        self.assertEqual(len(lines), 2, lines)
        found = receiver_fetches.https_fetches(lines, ["192.0.2.9"], cert_receiver.HTTPS_PREFIX)
        self.assertEqual(list(found), ["192.0.2.9"])
        self.assertEqual(
            receiver_fetches.ACCESS_LOG.name,
            (logged.group(1) if logged else "").split()[1].rsplit("/", 1)[1],
        )

    def get(self, port: int, path: str, password: str | None) -> int:
        headers = {}
        if password is not None:
            token = base64.b64encode(f"192.0.2.9:{password}".encode()).decode()
            headers["Authorization"] = f"Basic {token}"
        for _ in range(50):
            try:
                connection = HTTPConnection("127.0.0.1", port, timeout=5)
                connection.request("GET", path, headers=headers)
                status = connection.getresponse().status
                connection.close()
                return status
            except ConnectionRefusedError:
                time.sleep(0.1)
        self.fail("nginx did not listen")


class TheAccessLogKeepsNoSignInCode(unittest.TestCase):
    """Review 26-12-01, S1: an identity provider sends a sign-in back with a code
    and a state in the address, and `combined` wrote both, and the next page's
    referrer wrote them again. Asked of a running nginx with the site's own
    format and access log line."""

    MARKER = "not-in-any-log-1f3a"

    def setUp(self) -> None:
        if not Path(NGINX).exists():
            self.skipTest("nginx is not installed here")

    def test_the_path_status_and_time_are_logged_and_the_query_and_referrer_are_not(self) -> None:
        site = (TEMPLATE / "haprion.nginx.example").read_text()
        formatted = re.search(r"^log_format haprion_access .*?;$", site, re.M | re.S)
        logged = re.search(r"^\s*(access_log \S*/haprion\.access\.log .*;)$", site, re.M)
        self.assertIsNotNone(formatted)
        self.assertIsNotNone(logged)
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            access = (logged.group(1) if logged else "").replace("/var/log/nginx/", f"{root}/")

            def config(port: int) -> str:
                return (
                    f"pid {root}/nginx.pid;\nerror_log {root}/error.log;\nevents {{}}\n"
                    f"http {{\n{formatted.group(0) if formatted else ''}\n"
                    f"  server {{\n    listen 127.0.0.1:{port};\n    {access}\n"
                    "    location / { return 204; }\n  }\n}\n"
                )

            with serving(self, root, config) as port:
                path = f"/login/oidc/callback?code={self.MARKER}&state={self.MARKER}"
                referrer = f"https://manager.example.com{path}"
                for _ in range(50):
                    try:
                        connection = HTTPConnection("127.0.0.1", port, timeout=5)
                        connection.request("GET", path, headers={"Referer": referrer})
                        status = connection.getresponse().status
                        connection.close()
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.1)
                else:
                    self.fail("nginx did not listen")
            written = (root / "haprion.access.log").read_text()

        self.assertEqual(status, 204)
        self.assertNotIn(self.MARKER, written)
        self.assertRegex(written, r'"GET /login/oidc/callback HTTP/1\.1" 204 0 \d+\.\d{3} ')

    def test_uvicorn_writes_no_access_log_of_its_own(self) -> None:
        launcher = (TEMPLATE.parent / "bin" / "haprion-web").read_text()
        starts = re.findall(r'exec "\$\{release\}/venv/bin/uvicorn".*?(?=\n\S|\Z)', launcher, re.S)
        self.assertEqual(len(starts), 2)
        for start in starts:
            self.assertIn("--no-access-log", start)


if __name__ == "__main__":
    unittest.main()
