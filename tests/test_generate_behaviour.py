"""What HAProxy actually does with what we generate.

The golden files prove the generator is deterministic. They cannot prove it is
right: a wrong rule frozen into a golden file is just as stable as a correct
one. This test runs the generated configuration in a real HAProxy, sends real
requests through it, and holds the result against what `route_match` says
should happen.

It exists because that difference is not theoretical. The first version of the
generator put path rewrites in the frontend, which passed `haproxy -c` and
produced golden files that looked entirely reasonable - and routed `/api/orders`
to the wrong backend, because HAProxy evaluates `http-request` rules before
`use_backend` and the rewritten path no longer matched the ACL that was about
to select the pool. Only a request through a running process shows that.

Skipped where HAProxy is not installed. A machine that cannot run the process
cannot answer the question, and a green result there would mean nothing.
"""

from __future__ import annotations

import ast
import base64
import contextlib
import fnmatch
import hashlib
import itertools
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from collections.abc import Mapping
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import yaml

from haprion import cluster_definition, crs, geo, safe_yaml, tls_policy, waf_scope
from haprion.cluster_settings import ClusterSettings, Metrics
from haprion.config import AbuseProtection, Vip
from haprion.generate import (
    BLOCKLISTS_DIRECTORY,
    NODE_CERTIFICATE_DIR,
    WAF_BASE,
    WAF_NAMED_LOGDATA,
    WAF_RULES_AFTER_COUNTERS,
    WAF_RULES_BEFORE_COUNTERS,
    GeneratedLayer,
    GeneratorError,
    _waf_counter,
    counter_variables,
    generate,
    waf_counter_ids,
    waf_counter_rule,
    waf_unnamed_rules,
)
from haprion.path_lists import MAX_LISTS, Patterns, path_list
from haprion.proxy_model import (
    WAF_COUNTER_SLOTS,
    WAF_KEYED_FIELDS,
    ModelError,
    Proxy,
    WafException,
    load_proxy,
)
from haprion.route_match import order_routes, redirect_target, rewrite, select
from haprion.traffic_collector import _waf_row
from tests import spawned
from tests.spawned import free_port, start_haproxy, wait_for


def load_apart(name: str, document: bytes) -> Proxy:
    """An object whose pools carry its own name in front (`locked-web`).

    A pool is named by itself in HAProxy since B250 and so must be unique in
    the cluster; the fixtures below share their templates, and with them the
    pool name `web`, between several objects of one layer.
    """

    data = yaml.safe_load(document)
    renamed = {key: f"{name}-{key}" for key in data["backends"]}
    data["backends"] = {renamed[key]: value for key, value in data["backends"].items()}
    if "backend" in data:
        data["backend"] = renamed[data["backend"]]
    for route in data.get("routes") or ():
        if "backend" in route:
            route["backend"] = renamed[route["backend"]]
    return load_proxy(name, yaml.safe_dump(data, sort_keys=False).encode())


HOSTNAME = "shop.example.com"

#
# One echo server per pool, so a response identifies both which backend HAProxy
# chose and what path that backend was handed. Health checks are off: the
# question here is routing, and a pool marked down would answer every case with
# the same 503.
#
POOLS = ("web", "api", "orders", "site2")

OBJECT = """
schema: 1
name: shop
hostnames: [{hostname}]
listen:
  protocol: http
routes:
  - path: /
    backend: web
  - path: /api
    backend: api
    strip_prefix: /api
    add_prefix: /v2
  - path: /api/v1/orders
    backend: orders
  - path: /health
    match: exact
    backend: api
  - path: /legacy
    redirect:
      location: https://example.net/store
      status: 308
  - path: /site2
    backend: site2
  - path: /old-api
    backend: web
    strip_prefix: /old-api
    add_prefix: /new-api
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
  api:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {api}
  orders:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {orders}
  site2:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {site2}
"""

RESTRICTED = """
schema: 1
name: locked
hostnames: [locked.example.com]
listen:
  protocol: http
allow_from: [office]
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

#
# A limit of three over two pools. The window is long enough that nothing in a
# test run ages out of it, so the fourth request is the first one refused
# whatever the machine's speed.
#
LIMITED = """
schema: 1
name: limited
hostnames: [limited.example.com]
listen:
  protocol: http
rate_limit:
  window: 1m
  max_requests: 3
routes:
  - path: /
    backend: web
  - path: /api
    backend: api
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
  api:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {api}
"""

MAINTENANCE = """
schema: 1
name: closed
hostnames: [closed.example.com]
listen:
  protocol: http
maintenance:
  message: Åter kl. 18:00 (50 % klart), refunds cost $0 – välkommen 😀.
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

CLOSED_MESSAGE = "Åter kl. 18:00 (50 % klart), refunds cost $0 – välkommen 😀."

EDITED = """
schema: 1
name: edited
hostnames: [edited.example.com]
listen:
  protocol: http
headers:
  request:
    set:
      X-Tenant: '100% acme'
    add:
      X-Trace: '1'
    delete: [X-Debug]
  response:
    set:
      X-Frame-Options: DENY
      Content-Security-Policy: "default-src 'self'; frame-ancestors 'none'"
      X-Odd: 'it''s a\\b $HOME "q" 50%'
    delete: [Server]
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

GONE_MESSAGE = "unavailable:\n  message: Butiken på %URL% svarar inte, å ä ö 100 %.\n".encode()

GONE = """
schema: 1
name: gone
hostnames: [gone.example.com]
listen:
  protocol: http
unavailable:
  message: Butiken på %URL% svarar inte, å ä ö 100 %.
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

#
# A whole site moved elsewhere (B584): every route redirects, so the object has
# no pool; one path still has a page of its own on the new site.
#
MOVED = """
schema: 1
name: moved
hostnames: [moved.example.com]
listen:
  protocol: http
routes:
  - path: /
    redirect:
      location: https://example.net/
      status: 301
      keep_path: true
  - path: /shop
    redirect:
      location: https://example.net/store
      status: 308
  - path: /docs
    redirect:
      location: https://example.net/manual
      status: 301
      keep_path: true
  - path: /trail
    redirect:
      location: https://example.net/archive/
      status: 302
      keep_path: true
  - path: /precise
    match: exact
    redirect:
      location: https://example.net/archive/
      status: 302
      keep_path: true
"""

PAIR = """
schema: 1
name: pair
hostnames: [pair.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {dead}
      - host: 127.0.0.1
        port: {web}
"""

CORE = """
global
    daemon
    maxconn 100
    noreuseport
    default-path config
defaults
    mode http
    timeout connect 2s
    timeout client 5s
    timeout server 5s
"""


def write_release(root: Path, layer: GeneratedLayer, certificates: Path | None = None) -> list[str]:
    """Lay a generated layer out the way a release is, and return HAProxy's arguments.

    `conf.d` and `crt-lists` as siblings under one root, because that is the
    shape the node fetches and the shape a bind line's relative path is written
    against. Writing them flat and passing each file with `-f` would pass the
    certificate list to HAProxy as configuration, which is exactly the mistake
    the separate directory exists to make impossible.

    `default-path config` is in the core file for the same reason it has to be
    in a real cluster's: without it a relative path resolves against whatever
    directory the process happened to start in, and the node validates a copy
    of the release before installing it - two different directories, one line.
    """

    def local(content: str) -> str:
        #
        # The node points `/etc/haproxy/maps/` at the candidate's own maps when
        # it validates (`haprion-pull-deploy`); this is that step.
        #
        content = content.replace("/etc/haproxy/maps/", f"{root}/maps/")
        return (
            content
            if certificates is None
            else content.replace(NODE_CERTIFICATE_DIR, str(certificates))
        )

    (root / "conf.d").mkdir(exist_ok=True)
    (root / "haproxy.cfg").write_text(CORE)
    for name, content in layer.configuration.items():
        (root / "conf.d" / name).write_text(local(content))
    if layer.certificate_lists:
        (root / "crt-lists").mkdir(exist_ok=True)
        for name, content in layer.certificate_lists.items():
            (root / "crt-lists" / name).write_text(local(content))
    (root / "maps").mkdir(exist_ok=True)
    for name, content in layer.map_files.items():
        (root / "maps" / name).write_text(content)
    if layer.tls_files:
        (root / "tls").mkdir(exist_ok=True)
        for name, content in layer.tls_files.items():
            (root / "tls" / name).write_text(content)
    return ["-f", str(root / "haproxy.cfg"), "-f", str(root / "conf.d")]


def held_dead_port() -> socket.socket:
    """A port bound and never listened on: a connection to it is refused.

    Held for the test's life. A port only found free and let go was taken by
    another suite's server during a full gate run, and the "dead" server
    answered (26-10-14).
    """

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock


def echo_server(pool: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # the name is the library's
            body = f"{pool} {self.path}".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            """Silence. The test's own output is the interesting one."""

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class TheGeneratedConfigurationRoutesTheWayTheSemanticsSay(unittest.TestCase):
    servers: dict[str, ThreadingHTTPServer]
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int
    proxy: Proxy
    dead: tuple[socket.socket, socket.socket]

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        ports = {pool: free_port() for pool in POOLS}
        cls.servers = {pool: echo_server(pool, port) for pool, port in ports.items()}
        for port in ports.values():
            wait_for(port)

        cls.port = free_port()
        document = OBJECT.format(hostname=HOSTNAME, **ports).encode()
        cls.proxy = load_proxy("shop", document)

        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        restricted = load_apart("locked", RESTRICTED.format(web=ports["web"]).encode())
        closed = load_apart("closed", MAINTENANCE.format(web=ports["web"]).encode())
        #
        # A pool nothing listens on, so the failure is real rather than
        # simulated: HAProxy has to try the connection and fail it.
        #
        cls.dead = (held_dead_port(), held_dead_port())
        gone = load_apart("gone", GONE.format(web=cls.dead[0].getsockname()[1]).encode())
        #
        # Half the pool refuses connections. Health checks are off on purpose:
        # the question is what happens to a request that is already being
        # dispatched, not whether a check would eventually have removed it.
        #
        pair = load_apart(
            "pair", PAIR.format(dead=cls.dead[1].getsockname()[1], web=ports["web"]).encode()
        )
        limited = load_apart("limited", LIMITED.format(web=ports["web"], api=ports["api"]).encode())
        moved = load_proxy("moved", MOVED.encode())
        layer = generate(
            [cls.proxy, restricted, closed, gone, pair, limited, moved],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            networks={"office": ("198.51.100.0/24",)},
            ports={"http": cls.port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        for server in cls.servers.values():
            server.shutdown()
            server.server_close()
        for sock in cls.dead:
            sock.close()
        cls.directory.cleanup()

    def request(self, target: str, host: str = HOSTNAME) -> tuple[int, str]:
        """One request through the proxy, as its status and body.

        Spoken over `http.client` rather than a URL opener, because the target
        is a raw request line: `/api%2Fv1` has to arrive exactly as written,
        and anything that parses a URL first is free to normalise it and quietly
        test something other than what the case says.
        """

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", host)
            connection.endheaders()
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def through_haproxy(self, target: str) -> tuple[str, str]:
        status, body = self.request(target)
        self.assertEqual(status, 200, body)
        pool, _, path = body.partition(" ")
        return pool, path

    def test_haproxy_agrees_with_the_frozen_semantics_on_every_case(self) -> None:
        """The whole point: one truth, checked against the real thing.

        Each case is a request path from the plan's frozen rules. The expected
        answer is not written down here - it is computed by `route_match`, so
        the two implementations of the semantics have to agree, and a change to
        one without the other fails.
        """

        ordered = order_routes(self.proxy.routes)
        cases = [
            "/",
            "/about",
            "/api",
            "/api/",
            "/api/orders",
            "/apix",
            "/apix/v1",
            "/api/v1/orders",
            "/api/v1/orders/17",
            "/health",
            "/health/",
            "/healthz",
            "/api/orders?id=7&sort=a%20b",
            "/shop?next=/api/v1/orders",
            "/a%20b",
            "/api%2Fv1",
            #
            # Doubled slashes (26-11-08): the path test on an object's page
            # answers any path a reader types, so the model has to hold where
            # a path ends in two slashes or carries two inside it. Not `//api`:
            # Python's http.server reduces a leading `//` to `/` before this
            # backend reads the path, so what HAProxy sent cannot be seen.
            #
            "/health//",
            "/api//",
            "/api//orders",
            #
            # The two kinds a reader meets first (B585): a path to a backend of
            # its own, and a path rewritten on the backend everything else
            # goes to, which the frontend's mark tells apart from it.
            #
            "/site2",
            "/site2/a",
            "/old-api",
            "/old-api/",
            "/old-api/v1/orders?id=7",
            "/old-apix",
        ]

        for target in cases:
            with self.subTest(target):
                route = select(ordered, target)
                assert route is not None, target

                self.assertEqual(
                    self.through_haproxy(target),
                    (route.backend, rewrite(route, target)),
                )

    def test_a_route_may_answer_with_a_redirect_instead_of_a_pool(self) -> None:
        """Served from a backend, so it takes part in the same longest-prefix order.

        A redirect written as an `http-request` rule in the frontend would be
        evaluated before any `use_backend`, and a short redirect path would then
        shadow a longer route that should have won.
        """

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/legacy", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", HOSTNAME)
            connection.endheaders()
            response = connection.getresponse()
            response.read()

            self.assertEqual(response.status, 308)
            self.assertEqual(response.getheader("location"), "https://example.net/store")
        finally:
            connection.close()

    def test_a_site_with_no_pool_redirects_every_path(self) -> None:
        """B584, B586: the root's redirect answers everything a deeper route does not.

        The address is computed by `route_match.redirect_target`, so the two
        statements of keeping the path have to agree, as the routing does.
        """

        moved = load_proxy("moved", MOVED.encode())
        ordered = order_routes(moved.routes)
        #
        # Review 26-12-13, GA-03: a location that ends in `/` keeps it when
        # nothing follows the route's path, in HAProxy as in the reference.
        #
        kept_the_slash = {
            "/trail": "https://example.net/archive/",
            "/trail?x=1": "https://example.net/archive/?x=1",
            "/trail/": "https://example.net/archive/",
            "/trail/a?b=1": "https://example.net/archive/a?b=1",
            "/precise": "https://example.net/archive/",
            "/precise?x=1": "https://example.net/archive/?x=1",
            "/precise/": "https://example.net/archive/",
        }
        for target, status in (
            ("/", 301),
            ("/anything/at/all?x=1", 301),
            ("/a,b(c)", 301),
            ("/shop", 308),
            ("/shop/item", 308),
            ("/docs", 301),
            ("/docs/", 301),
            ("/docs/guide?page=2", 301),
            ("/docsx", 301),
            ("/trail", 302),
            ("/trail?x=1", 302),
            ("/trail/", 302),
            ("/trail/a?b=1", 302),
            ("/precise", 302),
            ("/precise?x=1", 302),
            ("/precise/", 302),
        ):
            with self.subTest(target):
                route = select(ordered, target)
                assert route is not None
                connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
                try:
                    connection.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
                    connection.putheader("Host", "moved.example.com")
                    connection.endheaders()
                    response = connection.getresponse()
                    response.read()
                    self.assertEqual(response.status, status)
                    self.assertEqual(response.getheader("location"), redirect_target(route, target))
                    expected = kept_the_slash.get(target)
                    if expected is not None:
                        self.assertEqual(response.getheader("location"), expected)
                finally:
                    connection.close()

    def test_a_longer_route_still_wins_over_a_shorter_redirect(self) -> None:
        """Segment matching, not text matching: `/legacyx` is a different path."""

        self.assertEqual(self.through_haproxy("/legacyx"), ("web", "/legacyx"))

    def test_a_request_for_another_host_reaches_no_object(self) -> None:
        """The host ACL is a condition, not decoration.

        With no object claiming the name there is no `use_backend` that holds
        and no default, so HAProxy answers 503 itself. That is the intended
        outcome: an unclaimed hostname must not fall into whichever object
        happens to be listed first.
        """

        status, _ = self.request("/", host="other.example.net")

        self.assertEqual(status, 503)

    def test_a_restricted_object_refuses_a_visitor_from_outside_its_networks(self) -> None:
        """The allowlist is a deny, and it fires before routing.

        The request comes from the loopback address, which is in none of the
        named networks, so the answer has to be a refusal rather than the site.
        A restriction that quietly fell through to another rule would look like
        it worked right up until somebody checked.
        """

        status, _ = self.request("/", host="locked.example.com")

        self.assertEqual(status, 403)

    def test_a_rate_limit_counts_every_path_of_the_object_and_no_other_object(self) -> None:
        """One table for the object, and only for the object.

        The requests alternate between the two pools, so a table per pool would
        let all four through. The site next to it on the same address is asked
        last, from the same source that has just been refused, and has to
        answer: a limit that spread to the shared frontend would refuse it.
        """

        statuses = [
            self.request(path, host="limited.example.com")[0] for path in ("/", "/api", "/", "/api")
        ]

        self.assertEqual(statuses, [200, 200, 200, 429])
        self.assertEqual(self.request("/")[0], 200)

    def test_an_object_in_maintenance_answers_instead_of_routing(self) -> None:
        """The pool behind it is up and answering, and is still not reached.

        Run in a frontend shared with two serving objects, because that is the
        risk the rule carries: `http-request` rules are evaluated for every
        request on the address, and one written without its host condition
        would take the whole cluster down while looking correct in isolation.
        """

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "closed.example.com")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode()

            self.assertEqual(response.status, 503)
            self.assertEqual(body, CLOSED_MESSAGE)
            self.assertEqual(response.getheader("content-type"), "text/plain; charset=utf-8")
            self.assertEqual(response.getheader("cache-control"), "no-store")
        finally:
            connection.close()

    def test_a_pool_that_cannot_be_reached_answers_in_the_object_s_own_words(self) -> None:
        """The one page a site cannot serve for itself.

        Nothing is listening on the pool's port, so this is the answer HAProxy
        produces on its own behalf - and without `http-error` it would be the
        grey default that names neither the site nor a way to report it.
        """

        status, body = self.request("/", host="gone.example.com")

        self.assertEqual(status, 503)
        self.assertEqual(body, "Butiken på gone.example.com svarar inte, å ä ö 100 %.")

    def test_a_dead_server_in_a_live_pool_costs_nobody_an_error(self) -> None:
        """What `option redispatch` buys, and it is not a small thing.

        Without it a retry goes back to the server that just refused the
        connection, and a pool of two with one dead server answers every other
        request with 503. Measured that way on 3.4.4 on this machine before the
        option was written into the generator.
        """

        for attempt in range(4):
            with self.subTest(attempt):
                status, _ = self.request("/", host="pair.example.com")

                self.assertEqual(status, 200)

    def test_the_other_objects_on_the_address_go_on_serving(self) -> None:
        self.assertEqual(self.request("/", host=HOSTNAME), (200, "web /"))

    def test_the_host_header_may_carry_a_port_and_any_case(self) -> None:
        for host in (HOSTNAME.upper(), f"{HOSTNAME}:80", f"{HOSTNAME.upper()}:8080"):
            with self.subTest(host):
                self.assertEqual(self.request("/", host=host), (200, "web /"))


if __name__ == "__main__":
    unittest.main()


HTTPS_OBJECT = """
schema: 1
name: app
hostnames: [{hostname}]
listen:
  protocol: https
  certificate: {certificate}
  redirect_http: true
  hsts:
    max_age: 31536000
    include_subdomains: true
routes:
  - path: /
    backend: web
  - path: /old
    match: exact
    redirect:
      location: https://{hostname}/new
      status: 301
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

CERTIFICATE = "example-com"


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class ConnectionsThatFailBeforeARequest(unittest.TestCase):
    """B570, B571, B575, B576: the record of a connection that carried no request, and DHE.

    A generated release with the traffic record written to a socket, as the
    nodes write it: a TLS handshake that fails and an HTTP request HAProxy
    cannot read each leave a record marked `event: error`, with HAProxy's
    reason and, for TLS, what the client offered; a connection that sends
    nothing leaves none. A client that offers only a DHE cipher is served,
    which it was not without the generated `global`.
    """

    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    sink: socket.socket
    http_port: int
    https_port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        certificates = root / "certs"
        certificates.mkdir()
        openssl = shutil.which("openssl")
        assert openssl is not None
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(certificates / "key.pem"),
                "-out",
                str(certificates / "cert.pem"),
                "-days",
                "1",
                "-nodes",
                "-subj",
                f"/CN={HOSTNAME}",
            ],
            capture_output=True,
            check=True,
        )
        (certificates / f"{CERTIFICATE}.pem").write_bytes(
            (certificates / "cert.pem").read_bytes() + (certificates / "key.pem").read_bytes()
        )
        cls.http_port = free_port()
        cls.https_port = free_port()
        layer = generate(
            [
                load_proxy(
                    "app",
                    HTTPS_OBJECT.format(
                        hostname=HOSTNAME, certificate=CERTIFICATE, web=free_port()
                    ).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            certificates=(CERTIFICATE,),
            ports={"http": cls.http_port, "https": cls.https_port},
            traffic_logging=True,
        )
        arguments = write_release(root, layer, certificates)
        cls.sink = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cls.sink.bind(str(root / "log.sock"))
        cls.sink.settimeout(0.2)
        frontends = root / "conf.d" / "1000-frontends.cfg"
        frontends.write_text(
            frontends.read_text().replace(
                "log /var/lib/haproxy/dev/haprion-traffic ", f"log {root / 'log.sock'} "
            )
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.https_port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.sink.close()
        cls.directory.cleanup()

    def records(self, wait: float = 1.5) -> list[dict[str, object]]:
        found: list[dict[str, object]] = []
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            try:
                datagram = self.sink.recv(65536).decode()
            except TimeoutError:
                continue
            found.append(json.loads(datagram[datagram.index("{") :]))
        return found

    def stored(self, record: dict[str, object]) -> tuple[object, ...]:
        """The row the collector keeps for a record HAProxy wrote: the two read one form."""

        from haprion.traffic_collector import _record_row

        kind, row = _record_row("alpha", "node-a", json.dumps(record).encode())
        self.assertEqual(kind, "error", record)
        return row

    def client(self, ciphers: str) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        #
        # TLS 1.2 exactly: the ciphers below are 1.2's, and a floor said out
        # loud rather than left to the library's default (CodeQL
        # py/insecure-protocol, 26-12-11).
        #
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers(ciphers)
        return context

    def test_a_client_offering_only_dhe_is_served(self) -> None:
        """B571: without parameters OpenSSL offers no DHE cipher; the list names three."""

        self.records(0.3)
        with (
            socket.create_connection(("127.0.0.1", self.https_port), timeout=5) as raw,
            self.client("DHE-RSA-AES128-GCM-SHA256").wrap_socket(
                raw, server_hostname=HOSTNAME
            ) as tls,
        ):
            cipher = tls.cipher()
            assert cipher is not None
            self.assertEqual(cipher[0], "DHE-RSA-AES128-GCM-SHA256")

    def test_a_failed_handshake_is_recorded_with_its_reason_and_what_was_offered(self) -> None:
        self.records(0.3)
        with socket.create_connection(("127.0.0.1", self.https_port), timeout=5) as raw:
            port = raw.getsockname()[1]
            with self.assertRaises(ssl.SSLError):
                self.client("NULL-SHA256:@SECLEVEL=0").wrap_socket(raw, server_hostname=HOSTNAME)
        found = [r for r in self.records() if r.get("client_port") == port]
        self.assertEqual(len(found), 1, found)
        record = found[0]
        self.assertEqual(record["event"], "error")
        self.assertEqual(record["schema"], 1)
        self.assertEqual(record["error"], "SSL handshake failure")
        self.assertTrue(str(record["tls_error"]).endswith("::no shared cipher"), record)
        self.assertEqual(record["name"], HOSTNAME)
        #
        # The one cipher asked for, and whatever signalling value the client's
        # TLS library adds: Ubuntu's OpenSSL under Python 3.14 sends
        # TLS_EMPTY_RENEGOTIATION_INFO_SCSV, uv's 3.13 build does not.
        #
        offered = str(record["offered_ciphers"]).split(",")
        self.assertEqual(offered[0], "NULL-SHA256", record)
        self.assertTrue(all(cipher.endswith("_SCSV") for cipher in offered[1:]), record)
        self.assertEqual(record["port"], self.https_port)
        self.assertNotIn("method", record)
        row = self.stored(record)
        self.assertEqual((row[9], row[10]), (HOSTNAME, "SSL handshake failure"))
        self.assertEqual(row[17], record["offered_ciphers"])

    def test_a_request_haproxy_cannot_read_is_recorded_with_its_status(self) -> None:
        self.records(0.3)
        with socket.create_connection(("127.0.0.1", self.http_port), timeout=5) as raw:
            port = raw.getsockname()[1]
            raw.sendall(b"GARBAGE\r\n\r\n")
            raw.recv(4096)
        found = [r for r in self.records() if r.get("client_port") == port]
        self.assertEqual(len(found), 1, found)
        self.assertEqual(
            (found[0]["event"], found[0]["status"], found[0]["error_code"]), ("error", 400, 0)
        )
        row = self.stored(found[0])
        self.assertEqual((row[9], row[14], row[16], row[17]), ("", 400, "", ""))

    def test_the_vip_is_read_back_from_a_generated_frontend_and_from_no_other(self) -> None:
        """B570: a failed connection names its frontend; the page says the VIP."""

        from haprion.generate import _frontend_name, frontend_vip

        for name in ("main", "public-2", "edge-https"):
            for protocol in ("http", "https", "tcp-8443"):
                with self.subTest(name=name, protocol=protocol):
                    vip = Vip(name=name, address="192.0.2.1")
                    self.assertEqual(frontend_vip(_frontend_name(vip, protocol)), name)
        for other in ("stats", "mgd-main", "mgd--https", "mgd-main-quic", "fe-main-https"):
            with self.subTest(other=other):
                self.assertEqual(frontend_vip(other), "")

    def test_a_connection_that_sends_nothing_leaves_no_record(self) -> None:
        """B575: browsers drop the connections they opened ahead; `http-ignore-probes`."""

        self.records(0.3)
        ports = []
        for port in (self.http_port, self.https_port):
            raw = socket.create_connection(("127.0.0.1", port), timeout=5)
            ports.append(raw.getsockname()[1])
            raw.close()
        found = [r for r in self.records() if r.get("client_port") in ports]
        tls_closed = [
            r for r in found if r.get("error") == "Connection closed during SSL handshake"
        ]
        # A TLS connection closed before its hello is still a connection error; plain http is not.
        self.assertEqual([r for r in found if r not in tls_closed], [])
        for record in tls_closed:
            self.assertEqual(self.stored(record)[10], "Connection closed during SSL handshake")


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class TlsIsServedTheWayTheObjectAsksFor(unittest.TestCase):
    """The https half, proved by connecting rather than by reading the file.

    Three things are worth proving with a real client: that plain http is
    answered with a redirect and nothing else, that the certificate is actually
    served on the TLS listener, and that the Strict-Transport-Security header
    reaches the response - the last one because HAProxy refuses to place that
    header where the first attempt put it, and a silent placement mistake would
    look identical in the golden file.
    """

    server: ThreadingHTTPServer
    http_port: int
    https_port: int
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        certificates = root / "certs"
        certificates.mkdir()
        openssl = shutil.which("openssl")
        assert openssl is not None
        subprocess.run(
            [
                openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                str(certificates / "key.pem"),
                "-out",
                str(certificates / "cert.pem"),
                "-days",
                "1",
                "-nodes",
                "-subj",
                f"/CN={HOSTNAME}",
            ],
            capture_output=True,
            check=True,
        )
        (certificates / f"{CERTIFICATE}.pem").write_bytes(
            (certificates / "cert.pem").read_bytes() + (certificates / "key.pem").read_bytes()
        )

        backend = free_port()
        cls.server = echo_server("web", backend)
        wait_for(backend)

        cls.http_port = free_port()
        cls.https_port = free_port()
        document = HTTPS_OBJECT.format(
            hostname=HOSTNAME, certificate=CERTIFICATE, web=backend
        ).encode()

        layer = generate(
            [load_proxy("app", document)],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            certificates=(CERTIFICATE,),
            ports={"http": cls.http_port, "https": cls.https_port},
        )
        arguments = write_release(root, layer, certificates)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.https_port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def test_plain_http_is_redirected_and_serves_nothing(self) -> None:
        connection = HTTPConnection("127.0.0.1", self.http_port, timeout=5)
        try:
            connection.putrequest("GET", "/secret", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", HOSTNAME)
            connection.endheaders()
            response = connection.getresponse()

            self.assertEqual(response.status, 301)
            #
            # The redirect keeps the requested name and path and adds no port:
            # `redirect scheme https` rewrites the scheme only, so the browser
            # asks for the standard port. The path survives, which matters -
            # a redirect that drops it sends everybody to the front page.
            #
            self.assertEqual(response.getheader("Location"), f"https://{HOSTNAME}/secret")
        finally:
            connection.close()

    def test_the_object_is_served_over_tls_and_promises_https(self) -> None:
        context = ssl.create_default_context()
        #
        # The certificate is generated for this test and signed by nobody. The
        # question here is what HAProxy serves and which headers it adds, not
        # whether a throwaway certificate chains to a public root.
        #
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        connection = HTTPSConnection("127.0.0.1", self.https_port, timeout=5, context=context)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", HOSTNAME)
            connection.endheaders()
            response = connection.getresponse()

            self.assertEqual(response.status, 200)
            self.assertEqual(response.read().decode(), "web /")
            self.assertEqual(
                response.getheader("Strict-Transport-Security"),
                "max-age=31536000; includeSubDomains",
            )
        finally:
            connection.close()

    def test_an_answer_haproxy_makes_itself_promises_https_too(self) -> None:
        # A redirect, a refusal or the maintenance page never passes a server,
        # so a header set on the server's answer missed them (review 2026-10-24).
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        connection = HTTPSConnection("127.0.0.1", self.https_port, timeout=5, context=context)
        try:
            connection.putrequest("GET", "/old", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", HOSTNAME)
            connection.endheaders()
            response = connection.getresponse()

            self.assertEqual(response.status, 301)
            self.assertEqual(
                response.getheader("Strict-Transport-Security"),
                "max-age=31536000; includeSubDomains",
            )
        finally:
            connection.close()


def header_server(port: int) -> ThreadingHTTPServer:
    """A backend that answers with the request headers it was handed.

    The only way to see what a backend actually learns about a visitor. The
    file says which headers are written; this says which ones arrive.
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # the name is the library's
            body = "".join(f"{name}: {value}\n" for name, value in self.headers.items()).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            """Silence."""

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class WhatTheBackendLearnsAboutTheVisitor(unittest.TestCase):
    """Behind a proxy an application knows nothing it is not told.

    Measured before this was built: a request that arrived over TLS reached the
    backend as plain HTTP carrying `host`, `user-agent` and `accept`, and
    nothing else. The client address and the scheme exist only in the proxy.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        backend = free_port()
        cls.server = header_server(backend)
        wait_for(backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        document = GONE.format(web=backend).encode().replace(GONE_MESSAGE, b"")
        layer = generate(
            [
                load_proxy("gone", document),
                load_apart("edited", EDITED.format(web=backend).encode()),
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            #
            # Loopback is the address every request in this test arrives from,
            # so it stands in for the front-line proxy a cluster names.
            #
            trusted_proxies=("198.51.100.0/24",),
            ports={"http": cls.port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def headers(
        self, sent: dict[str, str] | None = None, host: str = "gone.example.com"
    ) -> dict[str, str]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", host)
            for name, value in (sent or {}).items():
                connection.putheader(name, value)
            connection.endheaders()
            body = connection.getresponse().read().decode()
        finally:
            connection.close()
        return {
            name.strip().lower(): value.strip()
            for name, _, value in (line.partition(":") for line in body.splitlines())
        }

    def test_the_backend_is_told_the_address_and_the_scheme(self) -> None:
        headers = self.headers()

        self.assertEqual(headers["x-forwarded-for"], "127.0.0.1")
        self.assertEqual(headers["x-forwarded-proto"], "http")
        self.assertEqual(headers["x-forwarded-host"], "gone.example.com")

    def test_a_header_a_visitor_sent_is_thrown_away(self) -> None:
        """They are ordinary request headers, so anybody can claim to be anybody.

        The request arrives from loopback, which is in no trusted network, so
        what it claims about itself counts for nothing.
        """

        headers = self.headers(
            {
                "X-Forwarded-For": "203.0.113.99",
                "X-Forwarded-Proto": "https",
                "X-Forwarded-Host": "bank.example.com",
            }
        )

        self.assertEqual(headers["x-forwarded-for"], "127.0.0.1")
        self.assertEqual(headers["x-forwarded-proto"], "http")
        self.assertEqual(headers["x-forwarded-host"], "gone.example.com")


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class TheBrakeOnTrafficThatIsNotAVisitor(unittest.TestCase):
    """Proved by flooding a real HAProxy, not by reading the rule.

    A threshold written into a file says nothing about whether the counter it
    names is the one HAProxy increments.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        backend = free_port()
        cls.server = echo_server("web", backend)
        wait_for(backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        document = GONE.format(web=backend).encode().replace(GONE_MESSAGE, b"")
        layer = generate(
            [load_proxy("gone", document)],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            abuse_protection=AbuseProtection(window="10s", max_requests=5),
            ports={"http": cls.port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def status(self) -> int:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "gone.example.com")
            connection.endheaders()
            response = connection.getresponse()
            response.read()
            return int(response.status)
        finally:
            connection.close()

    def test_a_burst_is_served_until_the_threshold_and_refused_after(self) -> None:
        """429, not a silent drop: a retry loop that can read a code can be fixed."""

        answers = [self.status() for _ in range(12)]

        self.assertEqual(answers[0], 200)
        self.assertIn(429, answers)
        self.assertEqual(answers[-1], 429)


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AMonitorsAnsweredRequestsAreNotLogged(unittest.TestCase):
    """`not_logged_from` (B291), read from the records HAProxy writes.

    A rule in a file says nothing about what HAProxy does with a status it
    has not seen yet; the records do. The structured stream goes to a socket
    of this test's own instead of `/dev/log`.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    sink: socket.socket
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        backend = free_port()
        cls.server = echo_server("web", backend)
        wait_for(backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        cls.sink = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cls.sink.bind(str(root / "log.sock"))
        cls.sink.settimeout(0.2)
        document = GONE.format(web=backend).encode().replace(GONE_MESSAGE, b"")
        layer = generate(
            [load_proxy("gone", document)],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
            traffic_logging=True,
            settings=ClusterSettings(not_logged_from=("127.0.0.1/32",)),
        )
        arguments = write_release(root, layer)
        frontends = root / "conf.d" / "1000-frontends.cfg"
        frontends.write_text(
            frontends.read_text().replace(
                "log /var/lib/haproxy/dev/haprion-traffic ", f"log {root / 'log.sock'} "
            )
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.sink.close()
        cls.directory.cleanup()

    def ask(self, source: str, host: str) -> int:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5, source_address=(source, 0))
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", host)
            connection.endheaders()
            response = connection.getresponse()
            response.read()
            return int(response.status)
        finally:
            connection.close()

    def records(self) -> list[tuple[str, int]]:
        found = []
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                datagram = self.sink.recv(65536).decode()
            except TimeoutError:
                continue
            record = json.loads(datagram[datagram.index("{") :])
            found.append((str(record["client"]), int(record["status"])))
        return found

    def test_only_the_sources_answers_below_400_go_unlogged(self) -> None:
        answers = [
            self.ask("127.0.0.1", "gone.example.com"),
            self.ask("127.0.0.1", "nobody.example.com"),
            self.ask("127.0.0.2", "gone.example.com"),
        ]

        self.assertEqual(answers, [200, 503, 200])
        self.assertEqual(sorted(self.records()), [("127.0.0.1", 503), ("127.0.0.2", 200)])


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class HeaderEditsReachTheTraffic(unittest.TestCase):
    """Read off a running proxy, because the file cannot prove interpretation.

    A value written into a configuration line is not the value that arrives:
    `%` is a log-format alias, and `$NAME` is expanded inside double quotes.
    Both were measured on 3.4.4 on this machine, and both decided how the
    generator quotes.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        backend = free_port()
        cls.server = header_server(backend)
        wait_for(backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        layer = generate(
            [load_proxy("edited", EDITED.format(web=backend).encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def exchange(self, sent: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "edited.example.com")
            for name, value in sent.items():
                connection.putheader(name, value)
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode()
            answered = {name.lower(): value for name, value in response.getheaders()}
        finally:
            connection.close()
        received = {
            name.strip().lower(): value.strip()
            for name, _, value in (line.partition(":") for line in body.splitlines())
        }
        return received, answered

    def test_a_percent_sign_arrives_as_one_percent_sign(self) -> None:
        """Written as `%%`, because HAProxy reads a single one as an alias."""

        received, _ = self.exchange({})

        self.assertEqual(received["x-tenant"], "100% acme")

    def test_a_header_is_added_and_another_removed_on_the_way_in(self) -> None:
        received, _ = self.exchange({"X-Debug": "please"})

        self.assertEqual(received["x-trace"], "1")
        self.assertNotIn("x-debug", received)

    def test_a_quoted_policy_arrives_byte_for_byte(self) -> None:
        """A single quote is written '\\'' and the rest as it stands (B496, 2)."""

        _, answered = self.exchange({})

        self.assertEqual(
            answered["content-security-policy"], "default-src 'self'; frame-ancestors 'none'"
        )
        self.assertEqual(answered["x-odd"], 'it\'s a\\b $HOME "q" 50%')

    def test_the_answer_is_edited_on_the_way_out(self) -> None:
        _, answered = self.exchange({})

        self.assertEqual(answered["x-frame-options"], "DENY")
        self.assertNotIn("server", answered)


TCP_OBJECT = """
schema: 1
name: db
listen:
  protocol: tcp
  port: {port}
backend: pool
backends:
  pool:
    balance: leastconn
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class ARawPortIsForwardedAsItArrives(unittest.TestCase):
    """A tcp object proved by speaking through it, not by reading the file.

    Worth a running process because everything HTTP-shaped is *ignored* in
    `mode tcp` rather than refused - measured on 3.4.4 on this machine - so a
    configuration that reads correctly can behave nothing like it reads.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        backend = free_port()
        cls.server = echo_server("web", backend)
        wait_for(backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        layer = generate(
            [load_proxy("db", TCP_OBJECT.format(port=cls.port, web=backend).encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def test_the_stream_reaches_the_pool_untouched(self) -> None:
        """The backend behind it happens to speak HTTP; the proxy does not care."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", "/raw", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "anything.example.com")
            connection.endheaders()
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()

        self.assertEqual((response.status, body), (200, "web /raw"))

    def test_no_forwarded_header_is_added_on_the_way(self) -> None:
        """`option forwardfor` is HTTP-only, and writing it would be ignored anyway."""

        directory = Path(self.directory.name)
        written = (directory / "conf.d" / "1001-db.cfg").read_text()

        self.assertIn("mode tcp", written)
        self.assertNotIn("forwardfor", written)


BACKEND_TLS = """
schema: 1
name: secure
hostnames: [secure.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    tls:
      verify: {verify}
    health:
      type: disabled
    servers:
      #
      # A name rather than the address, because `verify` requires one: the
      # generator sends it as SNI, and the model refuses a verified pool that
      # has only an address to send. `localhost` is the same machine either
      # way, so what these cases measure is unchanged.
      #
      - host: localhost
        port: {web}
"""


BACKEND_TLS_POLICY = """
schema: 1
name: secure
hostnames: [secure.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    tls:
      verify: none
      policy: {policy}
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


def self_signed(
    directory: Path, name: str, *, expired: bool, common_name: str = "127.0.0.1"
) -> tuple[Path, Path]:
    """A certificate no trust store knows, optionally already out of date.

    Two separate reasons a peer should be rejected, and `verify none` ignores
    both. Proving them apart matters because they fail differently in the
    world: an unknown issuer is a deployment that was never finished, and an
    expired certificate is one that was and then lapsed.
    """

    openssl = shutil.which("openssl")
    assert openssl is not None
    key = directory / f"{name}-key.pem"
    certificate = directory / f"{name}-cert.pem"
    validity = (
        ["-not_before", "20200101000000Z", "-not_after", "20200102000000Z"]
        if expired
        else ["-days", "1"]
    )
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
            "-nodes",
            "-subj",
            f"/CN={common_name}",
            "-addext",
            f"subjectAltName=DNS:{common_name}"
            if not common_name[0].isdigit()
            else f"subjectAltName=IP:{common_name}",
            *validity,
        ],
        capture_output=True,
        check=True,
    )
    return certificate, key


def plain_server(port: int) -> ThreadingHTTPServer:
    """The same answers over no TLS at all.

    A management port that speaks plain HTTP on a machine whose traffic port
    speaks TLS - which is an ordinary thing for an appliance to do, and the
    reason `no-check-ssl` has to be expressible.
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # the name is the library's
            body = b"reached"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            """Silence."""

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def tls_server(port: int, certificate: Path, key: Path) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # the name is the library's
            body = b"reached"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: object) -> None:
            """Silence."""

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The same floor the probe holds its own connections to, so this backend
    # answers the way a real one would rather than however OpenSSL was built.
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(certificate), keyfile=str(key))
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class ReachingAPoolOverTls(unittest.TestCase):
    """What `verify` actually decides, proved against a real TLS backend.

    The generator writes one of two lines and there is no third: `ssl verify
    none` for `verify: none`, and `ssl verify required ca-file @system-ca` for
    `verify: system`. Reading the file cannot tell whether the second one is
    enforced - HAProxy refuses `verify required` without a CA outright, so a
    silent "verifying nothing" is not among the outcomes - but only a
    connection can show that the first really does accept what the second
    rejects.
    """

    directory: tempfile.TemporaryDirectory[str]
    root: Path
    servers: list[ThreadingHTTPServer]
    running: list[subprocess.Popen[bytes]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.servers = []
        cls.running = []

    @classmethod
    def tearDownClass(cls) -> None:
        for process in cls.running:
            process.terminate()
            process.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        cls.directory.cleanup()

    @spawned.retry_on_taken_port
    def reach(self, *, verify: str, expired: bool) -> int:
        """One request through a proxy whose pool speaks TLS, as a status."""

        name = f"{verify}-{'expired' if expired else 'unknown'}"
        certificate, key = self_signed(self.root, name, expired=expired)
        backend = free_port()
        server = tls_server(backend, certificate, key)
        self.servers.append(server)
        wait_for(backend)

        port = free_port()
        root = self.root / name
        root.mkdir()
        layer = generate(
            [load_proxy("secure", BACKEND_TLS.format(verify=verify, web=backend).encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        self.running.append(start_haproxy(binary, arguments, port))

        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "secure.example.com")
            connection.endheaders()
            return int(connection.getresponse().status)
        finally:
            connection.close()

    def test_verify_none_accepts_a_certificate_no_trust_store_knows(self) -> None:
        self.assertEqual(self.reach(verify="none", expired=False), 200)

    def test_verify_none_accepts_an_expired_certificate_too(self) -> None:
        """The cost of the setting, stated rather than assumed.

        `none` is not "check the dates but not the issuer" - it is no check at
        all, and a pool whose certificate lapsed keeps being served.
        """

        self.assertEqual(self.reach(verify="none", expired=True), 200)

    def test_verify_system_refuses_an_issuer_the_system_does_not_trust(self) -> None:
        """503, because the connection to the pool is what fails."""

        self.assertEqual(self.reach(verify="system", expired=False), 503)

    def test_verify_system_refuses_an_expired_certificate(self) -> None:
        self.assertEqual(self.reach(verify="system", expired=True), 503)


CHECKED_ON_ITS_OWN_PORT = """
schema: 1
name: secure
hostnames: [secure.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    tls:
      verify: none
    health:
      type: http
      path: /
      port: {health}
    servers:
      - host: 127.0.0.1
        port: {web}
"""


PLAINTEXT_CHECK_ON_A_TLS_POOL = """
schema: 1
name: secure
hostnames: [secure.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    tls:
      verify: none
    health:
      type: http
      tls: false
      path: /
      port: {health}
    servers:
      - host: 127.0.0.1
        port: {web}
"""


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class CheckingATlsPoolOnAnotherPort(unittest.TestCase):
    """A pool over TLS, checked on a port of its own.

    HAProxy sends checks over TLS on its own when the check goes to the traffic
    port, and stops doing so the moment the check is given a port - documented
    under `ssl` in 3.4.4 on this machine. A management port on a TLS pool is an
    ordinary thing to configure, and without `check-ssl` the probe arrives as
    plaintext at a port that speaks TLS: every server is marked down and the
    pool answers 503 while the file reads as though it should work.

    Proved against a real HAProxy rather than by reading the emitted line,
    because what is at stake is not the word on the server line but whether the
    servers come up.
    """

    directory: tempfile.TemporaryDirectory[str]
    root: Path
    servers: list[ThreadingHTTPServer]
    running: list[subprocess.Popen[bytes]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.servers = []
        cls.running = []

    @classmethod
    def tearDownClass(cls) -> None:
        for process in cls.running:
            process.terminate()
            process.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        cls.directory.cleanup()

    @spawned.retry_on_taken_port
    def test_the_pool_is_served_because_the_check_speaks_tls_too(self) -> None:
        certificate, key = self_signed(self.root, "checked", expired=False)
        web = free_port()
        health = free_port()
        for port in (web, health):
            server = tls_server(port, certificate, key)
            self.servers.append(server)
            wait_for(port)

        port = free_port()
        root = self.root / "checked"
        root.mkdir()
        layer = generate(
            [
                load_proxy(
                    "secure",
                    CHECKED_ON_ITS_OWN_PORT.format(web=web, health=health).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        self.running.append(start_haproxy(binary, arguments, port))

        #
        # Two checks at two seconds have to pass before a server rises, so the
        # first request after the proxy accepts connections is too early to say
        # anything either way.
        #
        deadline = time.monotonic() + 15
        status = 0
        while time.monotonic() < deadline:
            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
                connection.putheader("Host", "secure.example.com")
                connection.endheaders()
                status = int(connection.getresponse().status)
            finally:
                connection.close()
            if status == 200:
                break
            time.sleep(0.5)
        self.assertEqual(status, 200)

    @spawned.retry_on_taken_port
    def test_a_plaintext_check_port_on_a_tls_pool_brings_the_servers_up(self) -> None:
        """The combination that could not be written before `no-check-ssl`.

        An appliance whose traffic port speaks TLS and whose management port
        does not. Without the opt-out the check is sent as TLS to a plaintext
        port, which is `L6RSP` and a server marked down - so a 200 here says
        the word did what it says.
        """

        certificate, key = self_signed(self.root, "opted-out", expired=False)
        web = free_port()
        health = free_port()
        self.servers.append(tls_server(web, certificate, key))
        wait_for(web)
        self.servers.append(plain_server(health))
        wait_for(health)

        port = free_port()
        root = self.root / "opted-out"
        root.mkdir()
        layer = generate(
            [
                load_proxy(
                    "secure",
                    PLAINTEXT_CHECK_ON_A_TLS_POOL.format(web=web, health=health).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        self.running.append(start_haproxy(binary, arguments, port))

        deadline = time.monotonic() + 15
        status = 0
        while time.monotonic() < deadline:
            connection = HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
                connection.putheader("Host", "secure.example.com")
                connection.endheaders()
                status = int(connection.getresponse().status)
            finally:
                connection.close()
            if status == 200:
                break
            time.sleep(0.5)
        self.assertEqual(status, 200)


UPGRADE = """
schema: 1
name: live
hostnames: [live.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


def upgrade_server(port: int) -> socket.socket:
    """A backend that speaks the upgrade and then just moves bytes.

    Raw sockets rather than a WebSocket library: what is being measured is
    HAProxy's behaviour once the connection stops being a series of requests,
    and framing the payload would only add something else that can fail.

    `/slow` is the other half of the case - an ordinary response that arrives
    too late - and it is served on the same backend so that both outcomes come
    from one configuration.
    """

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)

    def serve() -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(client,), daemon=True).start()

    def handle(client: socket.socket) -> None:
        with client:
            client.settimeout(30)
            request = b""
            try:
                while b"\r\n\r\n" not in request:
                    chunk = client.recv(4096)
                    if not chunk:
                        return
                    request += chunk
            except OSError:
                return

            if b"upgrade: websocket" in request.lower():
                #
                # The accept value is computed rather than canned, because
                # HAProxy checks the response as well as the request: a 101
                # without it is rejected as an invalid answer and the client
                # sees 502 instead of a tunnel.
                #
                key = ""
                for line in request.decode("latin-1").splitlines():
                    name, _, value = line.partition(":")
                    if name.strip().lower() == "sec-websocket-key":
                        key = value.strip()
                accept = base64.b64encode(
                    hashlib.sha1(  # noqa: S324 - the value the protocol specifies
                        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                    ).digest()
                ).decode()
                client.sendall(
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: " + accept.encode() + b"\r\n\r\n"
                )
                try:
                    while True:
                        data = client.recv(4096)
                        if not data:
                            return
                        client.sendall(data)
                except OSError:
                    return

            #
            # Deliberately later than the shortened server timeout below, so
            # the request that is not a tunnel is cut while this one waits.
            #
            time.sleep(3)
            body = b"late"
            try:
                client.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                    b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body
                )
            except OSError:
                #
                # Expected in the case this branch exists for: HAProxy has
                # already given up on the response and closed the connection,
                # which is the outcome being measured.
                #
                return

    threading.Thread(target=serve, daemon=True).start()
    return listener


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AnUpgradedConnectionLivesOnTheTunnelTimeout(unittest.TestCase):
    """What keeps a WebSocket open, proved without waiting an hour for it.

    An upgraded connection stops being a series of requests, and `timeout
    server` would otherwise close it while it is idle and perfectly healthy.
    The generator writes `timeout tunnel 1h` into every http backend for
    exactly this, and there is no switch for it in the interface - a site that
    upgrades gets it because every site does.

    The generated `timeout server 50s` is shortened to 1s here, and nothing
    else is touched. Waiting out the real value would make this a minute-long
    test measuring the same thing, and the tunnel timeout is left exactly as
    the generator wrote it - it is the value under test.
    """

    backend: int
    listener: socket.socket
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        cls.backend = free_port()
        cls.listener = upgrade_server(cls.backend)
        wait_for(cls.backend)

        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        layer = generate(
            [load_proxy("live", UPGRADE.format(web=cls.backend).encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
        )
        for name, content in layer.configuration.items():
            shortened = content.replace("timeout server 50s", "timeout server 1s")
            assert "timeout tunnel 1h" in content or "1001-" not in name
            (root / name).write_text(shortened)

        arguments: list[str] = []
        for path in sorted(root.iterdir()):
            arguments += ["-f", str(path)]
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.listener.close()
        cls.directory.cleanup()

    def test_an_ordinary_response_is_cut_by_the_server_timeout(self) -> None:
        """The control. Without it the case below proves only that bytes move."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.putrequest("GET", "/slow", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "live.example.com")
            connection.endheaders()

            self.assertEqual(connection.getresponse().status, 504)
        finally:
            connection.close()

    def test_an_upgraded_connection_outlives_it_and_keeps_carrying_bytes(self) -> None:
        client = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        #
        # A complete handshake, key and version included. HAProxy checks the
        # shape of a websocket upgrade and answers 400 to one that is missing
        # them - so an abbreviated request here would test the refusal rather
        # than the tunnel.
        #
        # The key is generated, which is what the protocol says it is: sixteen
        # random bytes, base64. A literal one would also be a base64 blob in a
        # repository that scans for exactly those.
        #
        key = base64.b64encode(os.urandom(16))
        try:
            client.sendall(
                b"GET / HTTP/1.1\r\n"
                b"Host: live.example.com\r\n"
                b"Connection: Upgrade\r\n"
                b"Upgrade: websocket\r\n"
                b"Sec-WebSocket-Key: " + key + b"\r\n"
                b"Sec-WebSocket-Version: 13\r\n\r\n"
            )
            answer = client.recv(4096)
            self.assertIn(b"101", answer)

            #
            # Longer than the shortened server timeout and shorter than
            # anything else in the configuration, so the only rule that can
            # keep this connection alive is the tunnel timeout.
            #
            time.sleep(2.5)

            client.sendall(b"still here")
            self.assertEqual(client.recv(4096), b"still here")
        finally:
            client.close()


UNDERSCORED = """
schema: 1
name: lb-01-admin_web
hostnames: [admin.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: admin_web
backends:
  admin_web:
    balance: roundrobin
    servers:
      - host: 198.51.100.10
        port: 8080
"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AnUnderscoreInAName(unittest.TestCase):
    """Proved against the running binary, not against what a manual says.

    The object's name is the filename, part of every generated proxy name and
    the seed of its GUID, so widening what it may contain is a change to an
    identity rule. Underscore was let in because people already call these
    things that - and the only answer worth having on whether HAProxy minds is
    the one its own parser gives.

    A hyphen and an underscore side by side, in both the object name and the
    backend name, because that is where the generated names concatenate them.
    """

    def test_the_generated_configuration_is_accepted(self) -> None:
        proxy = load_proxy("lb-01-admin_web", UNDERSCORED.encode())
        layer = generate(
            [proxy],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            networks={},
            ports={"http": free_port()},
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            arguments = write_release(root, layer)
            binary = shutil.which("haproxy")
            assert binary is not None
            completed = subprocess.run(  # fixed binary, generated files
                [binary, "-c", *arguments],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_the_name_reaches_the_generated_proxy_names_intact(self) -> None:
        """An underscore silently rewritten would make two objects collide."""

        proxy = load_proxy("lb-01-admin_web", UNDERSCORED.encode())
        layer = generate(
            [proxy],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            networks={},
            ports={"http": free_port()},
        )
        written = "\n".join(layer.configuration.values())

        self.assertIn("lb-01-admin_web", written)
        self.assertIn("admin_web", written)


class EveryClassThatStartsHaproxySaysSoFirst(unittest.TestCase):
    """The guard is a list, and a list nobody holds falls behind the file.

    Four classes here spawned a real HAProxy without the `skipUnless` every
    other one carries. They passed on a machine that has HAProxy and errored in
    CI, which has none - `setUpClass` asserted on the missing binary rather than
    skipping, so a runner without the program reported four broken tests instead
    of four it could not run.

    Read from the syntax rather than from the classes themselves, because the
    decorator leaves nothing to inspect where HAProxy *is* installed: it sets
    the skip flag only when its condition is false, so on this machine a guarded
    class and an unguarded one look identical at runtime.
    """

    @staticmethod
    def _starts_haproxy(node: ast.ClassDef) -> bool:
        """Whether this class calls `start_haproxy` anywhere inside it.

        The call and not the text. A first version looked for the name in the
        class's source, and the class doing the looking contains that name -
        so it found itself and nothing else could ever be added without the
        same trap.
        """

        return any(
            isinstance(inner, ast.Call)
            and isinstance(inner.func, ast.Name)
            and inner.func.id == "start_haproxy"
            for inner in ast.walk(node)
        )

    def test_a_class_that_spawns_one_is_skipped_where_there_is_none(self) -> None:
        #
        # Every test file, not just this one. The guard read its own module
        # until 2026-09-06, which is the failure its own docstring describes -
        # a behaviour test written in a new file inherited none of it, and the
        # runner without HAProxy would have reported it broken rather than
        # skipped. There is no list of files to keep in step: the directory is
        # the list.
        #
        unguarded = sorted(
            f"{path.name}:{node.name}"
            for path in sorted(Path(__file__).parent.glob("test_*.py"))
            for node in ast.parse(path.read_text(encoding="utf-8")).body
            if isinstance(node, ast.ClassDef)
            and self._starts_haproxy(node)
            and not any("skipUnless" in ast.dump(decorator) for decorator in node.decorator_list)
        )

        self.assertEqual(unguarded, [], "these start HAProxy with nothing saying they may not")

    def test_the_check_would_notice_one(self) -> None:
        """A check that cannot fail is not a check."""

        unguarded = ast.parse(
            "class Bare:\n    def setUp(self):\n        start_haproxy(1, [], 2)\n"
        )
        (bare,) = unguarded.body
        if not isinstance(bare, ast.ClassDef):
            raise AssertionError("the sample did not parse as a class")

        self.assertTrue(self._starts_haproxy(bare))


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class HowOldAPoolMayBe(unittest.TestCase):
    """The `legacy` policy, proved against a backend that really is that old.

    It exists for one case: an appliance whose web interface speaks nothing
    above TLS 1.1 - a print server, a lights-out card, something with a decade
    on it. There is no such thing to point at in a test environment, so the
    stand-in is OpenSSL told to be one.

    Both halves of the policy are load-bearing and neither is enough alone.
    `ssl-min-ver TLSv1.1` says what HAProxy may negotiate; `@SECLEVEL=0` says
    what OpenSSL will let it. The nodes run at security level 2, which refuses
    everything below TLS 1.2 whatever the version keyword asked for, so a
    policy with only the first would be a setting that reads correctly and
    changes nothing.

    The other direction matters as much: `intermediate` is what a pool gets
    when its object names no policy, and this proves that default is a real
    floor rather than a line in a file.
    """

    directory: tempfile.TemporaryDirectory[str]
    root: Path
    running: list[subprocess.Popen[bytes]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.running = []

    @classmethod
    def tearDownClass(cls) -> None:
        for process in cls.running:
            process.terminate()
            process.wait(timeout=5)
        cls.directory.cleanup()

    @spawned.retry_on_taken_port
    def reach(self, *, policy: str) -> int:
        """One request through a proxy, to a pool that speaks only TLS 1.1."""

        certificate, key = self_signed(self.root, f"old-{policy}", expired=False)
        server, backend = spawned.old_tls_server(certificate, key, "-tls1_1")
        self.running.append(server)

        port = free_port()
        root = self.root / policy
        root.mkdir()
        document = BACKEND_TLS_POLICY.format(policy=policy, web=backend)
        layer = generate(
            [load_proxy("secure", document.encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        self.running.append(start_haproxy(binary, arguments, port))

        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", "secure.example.com")
            connection.endheaders()
            return int(connection.getresponse().status)
        finally:
            connection.close()

    def test_legacy_reaches_a_backend_that_speaks_only_tls_1_1(self) -> None:
        self.assertEqual(self.reach(policy="legacy"), 200)

    def test_intermediate_does_not(self) -> None:
        """503: the pool is refused, which is the floor doing its work."""

        self.assertEqual(self.reach(policy="intermediate"), 503)


STICKY_POOL = """
schema: 1
name: sticky
hostnames: [sticky.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    cookie: SRV
    health:
      type: disabled
    servers:
"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AVisitorStaysWhenThePoolIsReordered(unittest.TestCase):
    """The session cookie names the server, not its row in the list (26-12-25)."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    @spawned.retry_on_taken_port
    def ask(self, order: list[int], cookie: str | None = None) -> tuple[str, str | None]:
        """Who answers, and the cookie set, from a process of its own with the servers so listed."""

        port = free_port()
        root = Path(tempfile.mkdtemp(dir=self.directory.name))
        rows = "".join(f"      - host: 127.0.0.1\n        port: {web}\n" for web in order)
        layer = generate(
            [load_proxy("sticky", (STICKY_POOL + rows).encode())],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        process = start_haproxy(binary, write_release(root, layer), port)
        connection = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            headers = {"Host": "sticky.example.com"}
            if cookie is not None:
                headers["Cookie"] = cookie
            connection.request("GET", "/", headers=headers)
            answer = connection.getresponse()
            given = answer.getheader("Set-Cookie")
            return answer.read().decode().split()[0], given.split(";")[0] if given else None
        finally:
            connection.close()
            process.terminate()
            process.wait(timeout=5)

    def test_the_same_server_answers_wherever_it_stands(self) -> None:
        ports = {}
        for name in ("a", "b", "c"):
            port = free_port()
            server = echo_server(name, port)
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            ports[name] = port
        a, b, c = ports["a"], ports["b"], ports["c"]

        first, cookie = self.ask([a, b])
        self.assertEqual(first, "a")
        assert cookie is not None

        for order in ([b, a], [c, a, b], [b, c, a]):
            with self.subTest(order=order):
                self.assertEqual(self.ask(order, cookie), ("a", None))

        #
        # And where the server is gone, another takes the visitor, with a cookie of its own.
        #
        answered, given = self.ask([b, c], cookie)
        self.assertIn(answered, {"b", "c"})
        self.assertNotIn(given, {None, cookie})

        #
        # A cookie from before the change (`s1`) is one no server has.
        #
        self.assertNotIn(self.ask([a, b], "SRV=s1")[1], {None, "SRV=s1"})


LISTENER_POLICY = """
schema: 1
name: {name}
hostnames: [{host}]
listen:
  protocol: https
  certificate: {certificate}
{policy}routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


@unittest.skipUnless(
    shutil.which("haproxy") and shutil.which("openssl"),
    "haproxy or openssl is not installed here",
)
class OneListenerTwoSetsOfTerms(unittest.TestCase):
    """A site may hold its own certificate to terms the VIP did not set.

    Several sites answer on one address through SNI and share its bind line, so
    the bind line's policy is the VIP's. HAProxy will still hold one
    certificate on that listener to different terms than the next, chosen by
    the name the client asked for - which is what lets a site with a
    requirement of its own keep sharing an address instead of needing one.

    Proved through a real handshake, because the reading that matters is
    whether a client held to TLS 1.2 is served or refused, and a configuration
    file cannot say that.
    """

    directory: tempfile.TemporaryDirectory[str]
    root: Path
    running: list[subprocess.Popen[bytes]]
    port: int
    backend: ThreadingHTTPServer

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = Path(cls.directory.name)
        cls.running = []
        cls.port = free_port()
        backend = free_port()
        cls.backend = echo_server("web", backend)

        certificates = cls.root / "certs"
        certificates.mkdir()
        certificate, key = self_signed(
            cls.root, "shared", expired=False, common_name="*.example.com"
        )
        (certificates / "shared.pem").write_bytes(certificate.read_bytes() + key.read_bytes())
        documents = []
        for name, host, policy in (
            ("strict", "strict.example.com", "  tls: modern\n"),
            ("ordinary", "ordinary.example.com", ""),
            ("capped", "capped.example.com", "  tls: tls12only\n"),
            ("under", '"*.example.com"', ""),
            ("lone", "lone.example.net", "  vip: lone\n  tls: modern\n"),
        ):
            documents.append(
                load_apart(
                    name,
                    LISTENER_POLICY.format(
                        name=name, host=host, certificate="shared", policy=policy, web=backend
                    ).encode(),
                )
            )

        layer = generate(
            documents,
            vips={
                "main": Vip(name="main", address="127.0.0.1", tls_policy="intermediate"),
                "lone": Vip(name="lone", address="127.0.0.2", tls_policy="intermediate"),
            },
            default_vip="main",
            certificates=("shared",),
            ports={"https": cls.port, "http": free_port()},
        )
        arguments = write_release(cls.root, layer, certificates)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.running.append(start_haproxy(binary, arguments, cls.port))

    @classmethod
    def tearDownClass(cls) -> None:
        for process in cls.running:
            process.terminate()
            process.wait(timeout=5)
        cls.backend.shutdown()
        cls.backend.server_close()
        cls.directory.cleanup()

    def handshake(self, host: str | None, ceiling: ssl.TLSVersion) -> bool:
        """Whether a client that will go no higher than `ceiling` is served."""

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        #
        # Both ends of the range said rather than inherited, for the reason the
        # probe gives about its own floor: left unsaid, it is whatever OpenSSL
        # on this machine was built with, and the test would then be asserting
        # something about the machine as much as about the listener. 1.2 is the
        # project's floor everywhere, so it is the floor a client here uses.
        #
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ceiling
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw,
                context.wrap_socket(raw, server_hostname=host),
            ):
                return True
        except (ssl.SSLError, OSError):
            return False

    def negotiated(self, host: str) -> str | None:
        """Which version a client that would go as high as possible ended on."""

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with (
                socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw,
                context.wrap_socket(raw, server_hostname=host) as secure,
            ):
                return secure.version()
        except (ssl.SSLError, OSError):
            return None

    def request_status(self, sni: str | None, host: str, address: str = "127.0.0.1") -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with (
            socket.create_connection((address, self.port), timeout=5) as raw,
            context.wrap_socket(raw, server_hostname=sni) as secure,
        ):
            secure.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            status_line = secure.recv(4096).split(b"\r\n", 1)[0]
        return int(status_line.split()[1])

    def test_the_vip_decides_for_a_site_that_asks_for_nothing(self) -> None:
        """`intermediate` on the bind line, so a TLS 1.2 client is served."""

        self.assertTrue(self.handshake("ordinary.example.com", ssl.TLSVersion.TLSv1_2))

    def test_missing_and_unknown_sni_use_the_explicit_listener_fallback(self) -> None:
        self.assertTrue(self.handshake(None, ssl.TLSVersion.TLSv1_2))
        self.assertTrue(self.handshake("unknown.example.com", ssl.TLSVersion.TLSv1_2))

    def test_a_site_that_asked_for_more_gets_it(self) -> None:
        """Same listener, same port, same connection attempt - and refused.

        This is the whole of B82b in one assertion: the terms follow the name
        the client asked for, not the address it connected to.
        """

        self.assertFalse(self.handshake("strict.example.com", ssl.TLSVersion.TLSv1_2))

    def test_and_is_still_served_to_a_client_that_can_do_what_it_asked(self) -> None:
        """Otherwise the test above would pass on a listener that served nobody."""

        self.assertTrue(self.handshake("strict.example.com", ssl.TLSVersion.TLSv1_3))

    def test_a_capped_site_holds_a_modern_client_down_to_tls_1_2(self) -> None:
        """The only policy with a ceiling, and the only one this can prove.

        Every other name here is a floor, so a client that can do more is
        served more and the difference is invisible. `tls12only` exists for a
        client that breaks on TLS 1.3, and what it promises is that a listener
        which *could* speak 1.3 does not - which is a question only a real
        handshake answers.
        """

        self.assertEqual(self.negotiated("capped.example.com"), "TLSv1.2")

    def test_the_sites_beside_it_still_reach_tls_1_3(self) -> None:
        """The ceiling follows the name asked for, not the address."""

        self.assertEqual(self.negotiated("ordinary.example.com"), "TLSv1.3")

    def test_http_host_cannot_cross_from_another_tls_policy(self) -> None:
        self.assertEqual(self.request_status("ordinary.example.com", "strict.example.com"), 421)
        self.assertEqual(self.request_status(None, "strict.example.com"), 421)
        self.assertEqual(self.request_status("strict.example.com", "strict.example.com"), 200)

    def test_a_subdomain_s_own_connections_leave_out_another_policy_s_name(self) -> None:
        """Review 26-12-23, R42: `*.example.com` took the connection made for `strict`."""

        self.assertEqual(self.request_status("any.example.com", "other.example.com"), 200)
        self.assertEqual(self.request_status("strict.example.com", "other.example.com"), 421)

    def test_a_listener_whose_every_site_has_its_own_policy_is_held_to_it(self) -> None:
        """Review 26-12-23, R41: without a name the first certificate answers on the VIP's terms."""

        def status(sni: str | None) -> int:
            return self.request_status(sni, "lone.example.net", "127.0.0.2")

        self.assertEqual(status("lone.example.net"), 200)
        self.assertEqual(status(None), 421)
        self.assertEqual(status("unknown.example.net"), 421)


ADVANCED_SHOP = """
schema: 1
name: shop
hostnames: [shop.example.com]
listen:
  protocol: http
rate_limit:
  window: 10s
  max_requests: 1000
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    servers:
      - host: 127.0.0.1
        port: {web}
advanced: |
  http-request track-sc2 src table shop-logins if {{ path_beg /login }}
  http-request deny deny_status 429 if {{ path_beg /login }} {{ sc_http_req_rate(2) gt 3 }}
  http-request return status 200 content-type text/plain lf-string "sc1=%[sc_http_req_rate(1)]" if {{ path /count }}

  backend shop-logins
      stick-table type ip size 1k expire 1m store http_req_rate(1m)
"""

ADVANCED_APP = """
schema: 1
name: app
hostnames: [app.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    servers: []
advanced: |
  balance first
  server mine 127.0.0.1:{web}
"""

ADVANCED_RAW = """
schema: 1
name: raw
listen:
  protocol: tcp
  port: {port}
backend: pool
backends:
  pool:
    balance: roundrobin
    servers:
      - host: 127.0.0.1
        port: {web}
advanced: |
  tcp-request content reject if {{ src 127.0.0.1 }}
"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AdvancedConfigDoesWhatItsPlacementSays(unittest.TestCase):
    """Fas 17 (B223, B224), proved through a running HAProxy.

    `haproxy -c` accepts a second `track-sc0` and a rule in the wrong place
    without a word, so the placement is only shown right by traffic: the text's
    own counter refuses on its own threshold, the text reads the object's
    counter (which it can only do if it runs after the generated rules), a pool
    written by hand serves, and a tcp object's frontend line takes effect.
    """

    server: ThreadingHTTPServer
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int
    raw: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        web = free_port()
        cls.server = echo_server("web", web)
        wait_for(web)

        cls.port = free_port()
        cls.raw = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        layer = generate(
            [
                load_proxy("shop", ADVANCED_SHOP.format(web=web).encode()),
                load_apart("app", ADVANCED_APP.format(web=web).encode()),
                load_apart("raw", ADVANCED_RAW.format(web=web, port=cls.raw).encode()),
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            abuse_protection=AbuseProtection(window="10s", max_requests=1000),
            ports={"http": cls.port},
        )
        arguments = write_release(root, layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)
        wait_for(cls.raw)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def get(self, host: str, path: str) -> tuple[int, str]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", host)
            connection.endheaders()
            response = connection.getresponse()
            return int(response.status), response.read().decode()
        finally:
            connection.close()

    def test_the_text_s_counter_refuses_on_its_own_threshold_and_nowhere_else(self) -> None:
        logins = [self.get("shop.example.com", "/login")[0] for _ in range(6)]

        self.assertEqual(logins[:3], [200, 200, 200])
        self.assertEqual(logins[-1], 429)
        self.assertEqual(self.get("shop.example.com", "/")[0], 200)

    def test_the_text_runs_after_the_object_s_rate_limit_and_reads_its_counter(self) -> None:
        self.get("shop.example.com", "/")
        status, body = self.get("shop.example.com", "/count")

        self.assertEqual(status, 200)
        self.assertRegex(body, r"^sc1=[1-9][0-9]*$")

    def test_a_pool_written_by_hand_serves(self) -> None:
        self.assertEqual(self.get("app.example.com", "/x"), (200, "web /x"))

    def test_a_tcp_object_s_frontend_line_takes_effect(self) -> None:
        with socket.create_connection(("127.0.0.1", self.raw), timeout=5) as connection:
            connection.sendall(b"GET / HTTP/1.0\r\n\r\n")
            try:
                answer = connection.recv(100)
            except ConnectionResetError:
                answer = b""

        self.assertEqual(answer, b"")


FRAGMENTS = (
    ('"', "/%22"),
    ("“", "/%E2%80%9C"),
    ("”", "/%E2%80%9D"),
    ("＂", "/%EF%BC%82"),
    ("/(x(", "/a/%28X%28"),
    ("/.../", "/a/%2e%2e%2e/b"),
    ("winsxs", "/Win%53xS/a"),
    ("/ab/c", "/ab;x/c"),
    ("-i", "/a-i"),
    ("$x", "/%24x"),
    ("%x", "/%25x"),
    ("a#b", "/a%23b"),
)

GUARDED = """
schema: 1
name: guarded
hostnames: [guarded.example.com]
listen:
  protocol: http
deny_from:
  mode: deny
  sources: [203.0.113.0/24]
deny_rules:
  - name: admin-post
    mode: deny
    path: /admin
    methods: [POST]
  - name: scanner
    mode: log
    header:
      name: User-Agent
      contains: sqlmap
  - name: internal-office
    mode: deny
    path: /internal
    source: [192.0.2.0/24]
  - name: private-but-office
    mode: deny
    path: /private
    source: [office]
    source_negate: true
  - name: sweden-only
    mode: deny
    path: /se
    source: [country:se]
    source_negate: true
max_request_body: 64k
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

OFFICE_ONLY = """
schema: 1
name: office
hostnames: [office.example.com]
listen:
  protocol: http
allow_from: [office]
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


def body_server(port: int, *, all_methods: bool = False) -> ThreadingHTTPServer:
    """Answer GET and POST (optionally all methods) with the body size received."""

    seen: list[str] = []  # the paths that reached it

    class Handler(BaseHTTPRequestHandler):
        def answer(self) -> None:
            seen.append(self.path)
            received = 0
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                while True:
                    size = int(self.rfile.readline().strip(), 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    received += len(self.rfile.read(size))
                    self.rfile.readline()
            else:
                received = len(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            body = f"got {received}".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = answer  # the names are the library's
        if all_methods:
            do_PUT = do_PATCH = do_DELETE = answer
            do_HEAD = do_OPTIONS = do_TRACE = do_CONNECT = answer

        def log_message(self, *_: object) -> None:
            """Silence."""

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.seen = seen  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AdvisoryExamples(unittest.TestCase):
    def test_every_example_in_the_manual_in_deny_mode(self) -> None:
        manual = (Path(__file__).resolve().parents[1] / "docs/user-manual.md").read_text()
        section = manual.split("### From an advisory to Haprion\n", 1)[1]
        section = re.split(r"^#{1,3} ", section, maxsplit=1, flags=re.MULTILINE)[0]
        # Only top-level fences. The indented quotation inside the numbered
        # walkthrough illustrates a regular expression, not a request.
        parts = re.split(r"^```", section, flags=re.MULTILINE)
        server = body_server(0, all_methods=True)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        blocks: list[str] = []
        example = ""
        examples = 0
        for index in range(1, len(parts), 2):
            for heading in re.findall(r"^(?:#### |\*\*)(.+)", parts[index - 1], re.MULTILINE):
                example = heading.split("**")[0]
            language, _, body = parts[index].partition("\n")
            with self.subTest(example=example, block=index // 2 + 1):
                self.assertLess(index + 1, len(parts), "unclosed fence")
                self.assertTrue(parts[index + 1].startswith("\n"), "invalid closing fence")
                self.assertTrue(body.strip(), "empty block")
                if language == "yaml":
                    blocks.append(body)
                    self.assertLessEqual(len(blocks), 2)
                else:
                    self.assertEqual(language, "text")
                    self.assertTrue(blocks, "missing YAML")
                    examples += 1
                    current, blocks = blocks, []
                    self.check_example(current, body, server.server_port)
        self.assertFalse(blocks, f"{example} has no request block")
        self.assertGreater(examples, 0)

    def example(self, blocks: list[str], web: int) -> tuple[Proxy, dict[str, Patterns]]:
        lists: dict[str, Patterns] = {}
        fields: dict[str, Any] = {}
        for block in blocks:
            document = safe_yaml.load(block)
            self.assertIsInstance(document, dict)
            self.assertTrue(document)
            if set(document) == {"path_lists"}:
                entries = document["path_lists"]
                self.assertIsInstance(entries, list)
                self.assertLessEqual(len(entries), MAX_LISTS)
                for entry in entries:
                    self.assertLessEqual(set(entry), {"name", "paths", "description", "match"})
                    item = path_list(
                        entry["name"],
                        entry["paths"],
                        "" if entry.get("description") is None else entry["description"],
                        match=entry.get("match", "prefix"),
                    )
                    self.assertNotIn(item.name, lists)
                    lists[item.name] = item.patterns
            else:
                self.assertLessEqual(set(document), {"deny_paths", "deny_rules"})
                self.assertFalse(fields.keys() & document.keys())
                fields.update(document)
        self.assertTrue(fields, "missing object rules")
        if "deny_paths" in fields:
            fields["deny_paths"]["mode"] = "deny"
        for rule in fields.get("deny_rules", []):
            rule["mode"] = "deny"
        document = {
            "schema": 1,
            "name": "example",
            "hostnames": ["example.com"],
            "listen": {"protocol": "http"},
            "routes": [{"path": "/", "backend": "web"}],
            "backends": {
                "web": {
                    "balance": "roundrobin",
                    "health": {"type": "disabled"},
                    "servers": [{"host": "127.0.0.1", "port": web}],
                }
            },
            **fields,
        }
        return load_proxy("example", yaml.safe_dump(document).encode()), lists

    @spawned.retry_on_taken_port
    def check_example(self, blocks: list[str], requests: str, web: int) -> None:
        obj, lists = self.example(blocks, web)
        port = free_port()
        layer = generate(
            [obj],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
            path_lists=lists,
        )
        with tempfile.TemporaryDirectory() as directory:
            proxy = start_haproxy("haproxy", write_release(Path(directory), layer), port)
            try:
                for line in requests.splitlines():
                    with self.subTest(request=line):
                        self.check_request(line, port)
            finally:
                proxy.terminate()
                proxy.wait(timeout=5)

    def check_request(self, line: str, port: int) -> None:
        parsed = re.fullmatch(r"([A-Z]+) (/\S*)(?: \[([^: ]+): (.*)\])? +-> (refused|served)", line)
        if not parsed:
            self.fail("invalid example request")
        method, path, header, value, verdict = parsed.groups()
        headers = {"Host": "example.com"}
        if header:
            headers[header] = value
        with contextlib.closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
            client.request(method, path, headers=headers)
            response = client.getresponse()
            response.read()
            self.assertEqual(response.status, 403 if verdict == "refused" else 200)


# One rule that looks at a query, with the rest of its condition filled in by the case.
GUARD_RULES = """deny_rules:
  - name: guarded
    mode: deny
    query: {{contains: token}}
{condition}"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AccessRulesAnswerAndNameThemselvesInTheRealHaproxy(unittest.TestCase):
    """Fas 21 del A (B227), behind a trusted proxy - the case question 1 changed.

    The test connects from 127.0.0.1 and names it the trusted proxy, so every
    address condition is decided by the X-Forwarded-For the test writes. The
    rule a request met is read back from `txn.rule` itself: the harness adds
    one `http-after-response` line that copies it into a response header,
    which is a window onto the variable the traffic record logs, not a change
    to the rules under test.
    """

    servers: list[ThreadingHTTPServer]
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int
    written: str

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        web = free_port()
        cls.servers = [body_server(web)]
        wait_for(web)
        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        template = GUARDED.split("deny_from:")[0] + "{extra}\nroutes:" + GUARDED.split("routes:")[1]
        conditions = (
            (
                "fragments",
                "deny_rules:\n"
                + "".join(
                    f"  - name: part{i}\n    mode: deny\n    match: contains\n    path: '{fragment}'\n"
                    for i, (fragment, _) in enumerate(FRAGMENTS)
                ),
            ),
            (
                "search",
                """deny_rules:
  - name: quote
    mode: deny
    query: {contains: 'é"'}
  - name: words
    mode: deny
    query: {contains: a b}
  - name: combined
    mode: deny
    path: piece
    match: contains
    methods: [GET]
    query: {contains: token}
    header: {name: X-Test, present: true}
    source: [192.0.2.0/24]
""",
            ),
            ("guardpath", GUARD_RULES.format(condition="    path: /api/x\n")),
            ("guardmethod", GUARD_RULES.format(condition="    methods: [POST]\n")),
            *(
                (
                    f"guardhead{match}",
                    GUARD_RULES.format(
                        condition="    header: {name: X-Test, "
                        + (f"{match}: " + ("true" if match == "present" else "abc"))
                        + "}\n"
                    ),
                )
                for match in ("equals", "prefix", "contains", "present")
            ),
            ("guardsource", GUARD_RULES.format(condition="    source: [192.0.2.0/24]\n")),
            (
                "guardnegate",
                GUARD_RULES.format(
                    condition="    source: [192.0.2.0/24]\n    source_negate: true\n"
                ),
            ),
            ("guardbare", GUARD_RULES.format(condition="")),
            ("guarddenied", "deny_paths:\n  mode: deny\n  paths: [/admin]\n"),
            ("guarddeniedlog", "deny_paths:\n  mode: log\n  paths: [/admin]\n"),
            (
                "guardlimit",
                "path_limits:\n  - path: /login\n    max_requests: 5\n    window: 10s\n",
            ),
            ("guardlog", GUARD_RULES.format(condition="    mode: log\n    path: /api/x\n")),
            (
                "guardblock",
                GUARD_RULES.format(
                    condition="    mode: block\n    block_for: 2h\n    path: /api/x\n"
                ),
            ),
            (
                "guardtwo",
                "deny_rules:\n"
                "  - name: one\n    mode: deny\n    path: /one\n    query: {contains: token}\n"
                "  - name: two\n    mode: deny\n    path: /two\n    query: {contains: token}\n",
            ),
            (
                "bearer",
                "deny_rules:\n  - name: token\n    mode: deny\n"
                "    header: {name: Authorization, prefix: 'Bearer '}\n",
            ),
            (
                "plus",
                "deny_rules:\n  - name: union\n    mode: deny\n    query: {contains: union select}\n",
            ),
            *(
                (f"root{match}", GUARD_RULES.format(condition=f"    path: /\n    match: {match}\n"))
                for match in ("prefix", "contains")
            ),
            (
                "manyquery",
                "deny_rules:\n"
                + "".join(
                    f"  - name: q{i}\n    mode: deny\n    path: /p{i}\n    query: {{contains: token{i}}}\n"
                    for i in range(12)
                ),
            ),
            ("lengths", "max_request_body: 1k\nmax_path_length: 5\nmax_query_length: 5"),
            (
                "closed",
                "allow_from: [office, 192.0.2.0/24]\n"
                "maintenance:\n  message: Åter snart\n  let_through: [office, 'country:XX']\n",
            ),
            ("closedall", "maintenance:\n  message: Åter snart\n"),
            ("observe", "deny_rules:\n  - name: watch\n    query: {contains: token}"),
            *(
                (
                    f"lists{mode}",
                    f"deny_from:\n  mode: {mode}\n  sources: [scanners, 203.0.113.9, botnets]\n",
                )
                for mode in ("deny", "log")
            ),
            (
                "blocking",
                """deny_rules:
  - name: watch
    query: {contains: token}
  - name: stop
    mode: block
    block_for: 2h
    methods: [POST]
    query: {contains: stop}
""",
            ),
        )
        objects = [
            load_apart(
                name, template.replace("guarded", name).format(web=web, extra=extra).encode()
            )
            for name, extra in conditions
        ]
        layer = generate(
            [
                *objects,
                load_proxy("guarded", GUARDED.format(web=web).encode()),
                load_apart("office", OFFICE_ONLY.format(web=web).encode()),
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            networks={"office": ("198.51.100.0/24",)},
            blocklists=("botnets", "scanners"),
            ports={"http": cls.port},
            trusted_proxies=("127.0.0.1",),
            #
            # Two invented countries over documentation ranges: the rule reads
            # the file the generator writes, not the database.
            #
            countries=geo.Countries(
                stamp="2026-10-01",
                networks={"SE": ("198.51.100.0/25",), "XX": ("203.0.113.0/24",)},
            ),
        )
        #
        # Hung on a line every http frontend has: a frontend without the
        # traffic log has no `option httplog` (26-11-07), and a window that
        # finds no line to hang on would leave every name empty.
        #
        anchor = "    timeout client "
        window = "    http-after-response set-header X-Rule %[var(txn.rule)]\n" + anchor
        assert any(anchor in text for text in layer.configuration.values())
        (root / "blocklists").mkdir()
        for name, held in (
            ("botnets", "203.0.113.0/28\n"),
            ("scanners", "203.0.113.9\n203.0.113.10\n203.0.113.200\n"),
        ):
            (root / "blocklists" / f"{name}.lst").write_text(held)
        layer = GeneratedLayer(
            configuration={
                name: text.replace(anchor, window).replace(
                    BLOCKLISTS_DIRECTORY, str(root / "blocklists")
                )
                for name, text in layer.configuration.items()
            },
            certificate_lists=layer.certificate_lists,
            map_files=layer.map_files,
        )
        cls.written = "\n".join(layer.configuration.values())
        arguments = write_release(root, layer)
        # The block-mode query rule uses the fifth stick counter, a path limit the sixth.
        (root / "haproxy.cfg").write_text(
            CORE.replace("global\n", "global\n    tune.stick-counters 6\n", 1)
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        cls.directory.cleanup()

    def ask(
        self,
        target: str = "/",
        *,
        host: str = "guarded.example.com",
        visitor: str = "192.0.2.5",
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        chunked: bool = False,
    ) -> tuple[int, str]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", host)
            connection.putheader("X-Forwarded-For", visitor)
            for name, value in (headers or {}).items():
                connection.putheader(name, value)
            if body is not None and not chunked:
                connection.putheader("Content-Length", str(len(body)))
            if chunked:
                connection.putheader("Transfer-Encoding", "chunked")
            connection.endheaders()
            if body is not None and chunked:
                for start in range(0, len(body), 4096):
                    piece = body[start : start + 4096]
                    connection.send(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
                connection.send(b"0\r\n\r\n")
            elif body is not None:
                connection.send(body)
            response = connection.getresponse()
            response.read()
            return response.status, response.getheader("X-Rule") or ""
        finally:
            connection.close()

    def test_the_maintenance_page_lets_through_whom_it_names_and_lifts_no_other_rule(self) -> None:
        for visitor, expected in (
            ("198.51.100.7", 200),
            ("192.0.2.5", 503),
            # Let through, and missing from `allow_from`.
            ("203.0.113.9", 403),
        ):
            with self.subTest(visitor):
                self.assertEqual(self.ask(host="closed.example.com", visitor=visitor)[0], expected)
                self.assertEqual(self.ask(host="closedall.example.com", visitor=visitor)[0], 503)

    def test_a_header_prefix_with_a_trailing_space_meets_the_value_and_not_a_longer_word(
        self,
    ) -> None:
        host = "bearer.example.com"
        for value, expected in (
            ("Bearer token", (403, "token:deny")),
            ("  Bearer token  ", (403, "token:deny")),
            ("BearerX", (200, "")),
            ("Bearer", (200, "")),
        ):
            with self.subTest(value):
                self.assertEqual(
                    self.ask("/", host=host, headers={"Authorization": value}), expected
                )

    def test_a_query_fragment_with_a_space_meets_the_plus_and_the_percent_twenty_forms(
        self,
    ) -> None:
        host = "plus.example.com"
        for target, expected in (
            ("/?q=1+union+select+2", (403, "union:deny")),
            ("/?q=1%20union%20select", (403, "union:deny")),
            ("/?q=1+UNION+SELECT", (403, "union:deny")),
            ("/?q=1union%2Bselect", (200, "")),
            ("/?q=union", (200, "")),
        ):
            with self.subTest(target):
                self.assertEqual(self.ask(target, host=host), expected)

    def test_a_slash_that_every_path_holds_is_no_path_condition_as_a_prefix_or_inside_the_path(
        self,
    ) -> None:
        for match in ("prefix", "contains"):
            ours = [line for line in self.written.splitlines() if f"root{match}" in line]
            self.assertTrue(ours)
            with self.subTest(match=match, what="configuration"):
                for line in ours:
                    self.assertNotIn("path-chars", line)
                    self.assertNotIn("path-dots", line)
                    self.assertNotIn("-m sub '/'", line)
        for target, expected in (
            ("/x/./y", (200, "")),
            ("/sale/50%off", (200, "")),
            ("/x/%2e%2e/y", (200, "")),
            ("/x?a=token", (403, "guarded:deny")),
            ("/x?a=%", (400, "query-chars:deny")),
        ):
            for match in ("prefix", "contains"):
                with self.subTest(target=target, match=match):
                    self.assertEqual(self.ask(target, host=f"root{match}.example.com"), expected)

    def test_the_query_is_decoded_for_its_guards_once_however_many_rules_look_at_it(self) -> None:
        mine = [line for line in self.written.splitlines() if "manyquery" in line]
        setters = [line for line in mine if "set-var(txn.query_unreadable)" in line]
        guards = [line for line in mine if "var(txn.query_unreadable) -m found" in line]
        self.assertEqual(len(setters), 1)
        # One line for each of the twelve rules, the name it leaves: the refusal goes by that name.
        self.assertEqual(len(guards), 12)
        self.assertEqual(len([line for line in mine if "query,url_dec(1) -m found" in line]), 1)
        self.assertLess(self.written.index(setters[0]), self.written.index(guards[0]))
        for query in ("?a=%zz", "?a=50%off"):
            for path, expected in (
                ("/p3", (400, "query-chars:deny")),
                ("/p11", (400, "query-chars:deny")),
                ("/other", (200, "")),
            ):
                with self.subTest(path=path, query=query):
                    self.assertEqual(self.ask(path + query, host="manyquery.example.com"), expected)
        self.assertEqual(self.ask("/p4?x=token4", host="manyquery.example.com"), (403, "q4:deny"))

    def test_a_lone_percent_in_a_path_is_refused_on_an_object_that_guards_its_paths(self) -> None:
        """The manual says so: a browser sends `/sale/50%off` as written,
        and it is 400 for the object.

        Each of the three things that guard a path says it: a path rule that refuses, denied
        paths that refuse, and a path limit.
        """

        manual = " ".join(
            (Path(__file__).resolve().parents[1] / "docs/user-manual.md").read_text().split()
        )
        self.assertIn(
            "On an object whose path rules or denied paths refuse, or that has a path limit,"
            " that is answered 400 for every path of the object",
            manual,
        )
        for name in ("guardpath", "guarddenied", "guardlimit"):
            host = f"{name}.example.com"
            with self.subTest(name=name):
                self.assertEqual(self.ask("/sale/50%off", host=host), (400, "path-chars:deny"))
                self.assertEqual(self.ask("/sale/50%25off", host=host), (200, ""))
        self.assertEqual(self.ask("/sale/50%off", host="guardbare.example.com"), (200, ""))
        self.assertEqual(
            self.ask("/sale/50%off", host="guarddeniedlog.example.com"), (200, "path-chars:log")
        )

    def test_fragments_read_both_path_forms_once(self) -> None:
        host = "fragments.example.com"
        for i, (_, target) in enumerate(FRAGMENTS):
            with self.subTest(target):
                self.assertEqual(self.ask(target, host=host), (403, f"part{i}:deny"))
        for target in ("/ordinary/page", "/?q=winsxs", "/%252e%252e%252e/"):
            with self.subTest(target):
                self.assertEqual(self.ask(target, host=host), (200, ""))

    def test_query_decoding_and_guard_by_host(self) -> None:
        for query in ("?q=%u0027", "?p=%", "?%00"):
            for name, expected in (
                ("search", (400, "query-chars:deny")),
                ("blocking", (200, "query-chars:log")),
                ("observe", (200, "query-chars:log")),
                ("guarded", (200, "")),
            ):
                with self.subTest(query=query, name=name):
                    self.assertEqual(self.ask("/" + query, host=name + ".example.com"), expected)
        for query, rule in (
            ("", ""),
            ("?", ""),
            ("?%ff", ""),
            ("?q=%C3%A9%22", "quote"),
            ("?q=%C3%89%22", ""),
            ("?A+B", "words"),
            ("?a%2Bb", ""),
        ):
            with self.subTest(query=query):
                self.assertEqual(
                    self.ask("/" + query, host="search.example.com"),
                    (403, rule + ":deny") if rule else (200, ""),
                )

    def test_the_query_guard_looks_at_the_requests_its_rule_looks_at(self) -> None:
        bad = "a=50%off"
        refused = (400, "query-chars:deny")
        served = (200, "")
        cases: list[tuple[str, str, str, dict[str, str], str, tuple[int, str]]] = [
            ("guardpath", "GET", "/api/x?" + bad, {}, "192.0.2.5", refused),
            ("guardpath", "GET", "/api/x/y?" + bad, {}, "192.0.2.5", refused),
            ("guardpath", "GET", "/other?" + bad, {}, "192.0.2.5", served),
            ("guardmethod", "POST", "/?" + bad, {}, "192.0.2.5", refused),
            ("guardmethod", "GET", "/?" + bad, {}, "192.0.2.5", served),
            ("guardsource", "GET", "/?" + bad, {}, "192.0.2.5", refused),
            ("guardsource", "GET", "/?" + bad, {}, "198.51.100.1", served),
            ("guardnegate", "GET", "/?" + bad, {}, "192.0.2.5", served),
            ("guardnegate", "GET", "/?" + bad, {}, "198.51.100.1", refused),
            ("guardbare", "GET", "/any/where?" + bad, {}, "192.0.2.5", refused),
            ("guardbare", "GET", "/any/where?" + bad, {}, "198.51.100.1", refused),
            ("guardlog", "GET", "/api/x?" + bad, {}, "192.0.2.5", (200, "query-chars:log")),
            ("guardlog", "GET", "/other?" + bad, {}, "192.0.2.5", served),
            ("guardblock", "GET", "/api/x?" + bad, {}, "192.0.2.6", refused),
            # The refusal named no address to block: the same visitor is served.
            ("guardblock", "GET", "/api/x", {}, "192.0.2.6", served),
            ("guardtwo", "GET", "/one?" + bad, {}, "192.0.2.5", refused),
            ("guardtwo", "GET", "/two?" + bad, {}, "192.0.2.5", refused),
            ("guardtwo", "GET", "/three?" + bad, {}, "192.0.2.5", served),
            # A query that decodes is no business of the guard.
            ("guardbare", "GET", "/?a=caf%C3%A9", {}, "192.0.2.5", served),
            ("guardbare", "GET", "/?a=%2e", {}, "192.0.2.5", served),
        ]
        for match, held, other in (
            ("equals", "abc", "abd"),
            ("prefix", "abcdef", "xbcdef"),
            ("contains", "xxabcxx", "xxzzzxx"),
            ("present", "anything", None),
        ):
            name = f"guardhead{match}"
            header = {"X-Test": held}
            cases += [
                (name, "GET", "/?" + bad, header, "192.0.2.5", refused),
                (name, "GET", "/?" + bad, {}, "192.0.2.5", served),
            ]
            if other is not None:
                cases.append((name, "GET", "/?" + bad, {"X-Test": other}, "192.0.2.5", served))
        for name, method, target, headers, visitor, expected in cases:
            with self.subTest(name=name, method=method, target=target, headers=headers):
                self.assertEqual(
                    self.ask(
                        target,
                        host=f"{name}.example.com",
                        method=method,
                        visitor=visitor,
                        headers=headers,
                    ),
                    expected,
                )

    def test_empty_header_counts_and_every_condition_must_hold(self) -> None:
        for path, query, header, visitor, method in itertools.product(
            ("/Piece", "/other"),
            ("?TOKEN", ""),
            (None, "", "value"),
            ("192.0.2.5", "198.51.100.1"),
            ("GET", "POST"),
        ):
            with self.subTest(
                path=path, query=query, header=header, visitor=visitor, method=method
            ):
                hit = (
                    path == "/Piece"
                    and query
                    and header is not None
                    and visitor == "192.0.2.5"
                    and method == "GET"
                )
                self.assertEqual(
                    self.ask(
                        path + query,
                        host="search.example.com",
                        headers={} if header is None else {"X-Test": header},
                        visitor=visitor,
                        method=method,
                    ),
                    (403, "combined:deny") if hit else (200, ""),
                )

    def test_raw_lengths_and_precedence(self) -> None:
        host = "lengths.example.com"
        for path, query in itertools.product(
            ("/%61", "/%61b", "/%61bc"), ("", "?", "?a%62", "?ab%63", "?abc%64")
        ):
            with self.subTest(path=path, query=query):
                expected = (
                    (414, "path-length:deny")
                    if len(path) > 5
                    else (414, "query-length:deny")
                    if len(query) > 6
                    else (200, "")
                )
                self.assertEqual(self.ask(path + query, host=host), expected)
        self.assertEqual(
            self.ask("/abcdef?abcdef", host=host, method="POST", body=b"x" * 1025),
            (413, "body-limit:deny"),
        )

    def test_a_visitor_no_rule_names_is_served_and_named_by_nothing(self) -> None:
        self.assertEqual(self.ask(), (200, ""))

    def test_a_blocklist_names_itself_and_the_objects_own_addresses_do_not(self) -> None:
        """26-12-25: `deny-from` alone left whoever looked to find out which list it was."""

        for mode, status in (("deny", 403), ("log", 200)):
            for visitor, name in (
                ("203.0.113.9", "deny-from"),
                ("203.0.113.10", "deny-from/botnets"),
                ("203.0.113.200", "deny-from/scanners"),
            ):
                with self.subTest(mode=mode, visitor=visitor):
                    self.assertEqual(
                        self.ask(host=f"lists{mode}.example.com", visitor=visitor),
                        (status, f"{name}:{mode}"),
                    )
            self.assertEqual(self.ask(host=f"lists{mode}.example.com"), (200, ""))

    def test_deny_from_refuses_the_forwarded_address_not_the_proxy(self) -> None:
        self.assertEqual(self.ask(visitor="203.0.113.9"), (403, "deny-from:deny"))

    def test_every_condition_of_a_rule_must_hold(self) -> None:
        self.assertEqual(self.ask("/admin", method="POST", body=b"x"), (403, "admin-post:deny"))
        self.assertEqual(
            self.ask("/admin/users", method="POST", body=b"x"), (403, "admin-post:deny")
        )
        self.assertEqual(self.ask("/admin"), (200, ""))
        self.assertEqual(self.ask("/administrator", method="POST", body=b"x"), (200, ""))

    def test_a_path_rule_reads_the_path_as_the_backend_will(self) -> None:
        # Review 2026-10-04 F2: each of these passed a rule on /admin before.
        for target in ("/%61dmin", "//admin", "/admin%2Fusers", "/admin//users"):
            with self.subTest(target):
                self.assertEqual(
                    self.ask(target, method="POST", body=b"x"), (403, "admin-post:deny")
                )
        # B450, X03: IIS and Windows read a backslash as a slash.
        for target in (
            "/./admin",
            "/x/../admin",
            "/%2e%2e/admin",
            "/admin/.",
            "/%2E/admin",
            "/admin\\x",
            "/admin%5Cx",
            "/admin%5cx",
            "/%5Cadmin",
        ):
            with self.subTest(target):
                self.assertEqual(self.ask(target), (400, "path-dots:deny"))
        for target in ("/app//x", "/.well-known/x", "/a..b/c", "/a%20b"):
            with self.subTest(target):
                self.assertEqual(self.ask(target), (200, ""))

    def test_a_path_rule_reads_the_path_as_the_least_strict_backend_will(self) -> None:
        # Review 26-10-09 F1: IIS ignores case and a segment's trailing dots and
        # spaces, Java cuts `;parameters`; each passed a rule on /admin before.
        for target in (
            "/Admin",
            "/ADMIN/users",
            "/admin;x",
            "/admin;jsessionid=1/users",
            "/admin%3Bx",
            "/admin.",
            "/admin%20",
            "/admin.%20/users",
        ):
            with self.subTest(target):
                self.assertEqual(
                    self.ask(target, method="POST", body=b"x"), (403, "admin-post:deny")
                )
        for target in ("/admin%00", "/x%0d%0ay", "/a%7Fb"):
            with self.subTest(target):
                self.assertEqual(self.ask(target), (400, "path-chars:deny"))
        for target in ("/administrator", "/a.b/c", "/Static/x"):
            with self.subTest(target):
                self.assertEqual(self.ask(target, method="POST", body=b"x"), (200, ""))

    def test_a_path_that_cannot_be_decoded_gets_past_no_rule(self) -> None:
        # Review 26-11-24, PW01: the variable the rules read was left unset.
        for target in ("/admin/%zz", "/%u0061dmin", "/%zz/../admin", "/admin%2", "/x%"):
            with self.subTest(target):
                self.assertEqual(self.ask(target), (400, "path-chars:deny"))

    def test_a_logged_rule_lets_the_request_through_and_names_itself(self) -> None:
        self.assertEqual(
            self.ask(headers={"User-Agent": "sqlmap/1.8, like curl"}), (200, "scanner:log")
        )

    def test_a_refusal_names_itself_over_an_earlier_logged_match(self) -> None:
        self.assertEqual(
            self.ask("/admin", method="POST", body=b"x", headers={"User-Agent": "sqlmap"}),
            (403, "admin-post:deny"),
        )

    def test_a_rule_source_is_the_forwarded_address(self) -> None:
        self.assertEqual(self.ask("/internal", visitor="192.0.2.7"), (403, "internal-office:deny"))
        self.assertEqual(self.ask("/internal", visitor="198.51.100.7"), (200, ""))

    def test_all_but_these_sources_refuses_everyone_else(self) -> None:
        self.assertEqual(self.ask("/private", visitor="198.51.100.7"), (200, ""))
        self.assertEqual(
            self.ask("/private", visitor="192.0.2.5"), (403, "private-but-office:deny")
        )

    def test_a_country_is_read_from_its_file(self) -> None:
        self.assertEqual(self.ask("/se", visitor="198.51.100.7"), (200, ""))
        self.assertEqual(self.ask("/se", visitor="198.51.100.200"), (403, "sweden-only:deny"))

    def test_the_body_limit_holds_a_declared_length(self) -> None:
        self.assertEqual(self.ask(method="POST", body=b"a" * 60_000), (200, ""))
        self.assertEqual(self.ask(method="POST", body=b"a" * 70_000), (413, "body-limit:deny"))

    def test_a_long_chunked_body_is_let_through_and_marked(self) -> None:
        """A limit past the 16 kB buffer, so nothing a chunked body sends is held
        against it. Below the buffer the first chunks can already exceed the
        limit and the request is refused - which depends on what has arrived,
        and is why this case is written with a limit the buffer cannot reach."""

        self.assertEqual(
            self.ask(method="POST", body=b"a" * 200_000, chunked=True), (200, "body-unbounded:log")
        )

    def test_allow_from_reads_the_forwarded_address_behind_a_trusted_proxy(self) -> None:
        self.assertEqual(self.ask(host="office.example.com", visitor="198.51.100.7")[0], 200)
        self.assertEqual(self.ask(host="office.example.com", visitor="192.0.2.5")[0], 403)


FILE_FRAGMENTS = [
    '"',
    "“",
    "”",
    "＂",
    "/(X(",
    "/.../",
    "..\\",
    "/ab/c",
    "-tag",
    "$",
    "%tag",
    "Ä",
    "a#b",
]
DENIED_PATHS = """
schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: http
deny_paths:
  mode: {mode}
  lists: [scanners, fragments]
  paths: [/admin]
routes:
  - path: /
    backend: {name}-web
backends:
  {name}-web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""

#
# What a path must be answered, read from the real HAProxy (review 26-11-24,
# the reviewer's own point and PW01). `UNREADABLE` are paths `url_dec` cannot
# decode: the variable the rules read was left unset, and every rule that reads
# it - and the dot-segment refusal - let the request through (200).
#
READ_AS_DENIED = (
    "/.env",
    "/.ENV",
    "/%2eenv",
    "/.env;x=1",
    "/.env.",
    "/.env/x",
    "/admin/users",
    "/wp-login.php",
    "/WP-LOGIN.PHP/x",
)
UNREADABLE = ("/.env/%zz", "/%u002eenv", "/%zz/../.env", "/.env%2", "/admin/%zz", "/x%")
REFUSED_AS_PATHS = ("/x/../.env", "/.env%00")


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class DeniedPathsAnswerInTheRealHaproxy(unittest.TestCase):
    """*Denied paths* in each mode, and the paths that cannot be read (PW01)."""

    servers: list[ThreadingHTTPServer]
    haproxy: subprocess.Popen[bytes]
    directory: tempfile.TemporaryDirectory[str]
    port: int
    visitors = 0

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        web = free_port()
        cls.servers = [body_server(web)]
        wait_for(web)
        cls.port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        layer = generate(
            [
                load_proxy(mode, DENIED_PATHS.format(name=mode, mode=mode, web=web).encode())
                for mode in ("deny", "block", "log")
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
            trusted_proxies=("127.0.0.1",),
            #
            # `/.env` is on a list, a file the nodes load; `/admin` is the
            # object's own, written in the configuration.
            #
            path_lists={
                "scanners": Patterns(("/.env", "/Wp-Login.php")),
                "fragments": path_list("fragments", FILE_FRAGMENTS, match="contains").patterns,
            },
        )
        #
        # The window onto `txn.rule`, as the class above hangs it.
        #
        anchor = "    timeout client "
        # A backslash reaches the path-dots guard first. Observe the file
        # independently before that refusal without moving any generated rule.
        window = (
            "    http-request set-var(txn.file_hit) str(yes) if { path,url_dec,lower "
            "-m sub -f /etc/haproxy/maps/paths-fragments.lst }\n"
            "    http-after-response set-header X-File %[var(txn.file_hit)]\n"
            "    http-after-response set-header X-Rule %[var(txn.rule)]\n" + anchor
        )
        assert any(anchor in text for text in layer.configuration.values())
        layer = GeneratedLayer(
            configuration={
                name: text.replace(anchor, window) for name, text in layer.configuration.items()
            },
            certificate_lists=layer.certificate_lists,
            map_files=layer.map_files,
        )
        arguments = write_release(root, layer)
        #
        # A block tracks the visitor on a counter of its own, which the core
        # of a cluster that has one declares.
        #
        core = root / "haproxy.cfg"
        core.write_text(
            core.read_text().replace("global\n", "global\n    tune.stick-counters 5\n", 1)
        )
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        cls.directory.cleanup()

    def ask(self, target: str, mode: str, *, file_hit: bool | None = None) -> tuple[int, str]:
        # A visitor of its own for each request: a block holds the address.
        type(self).visitors += 1
        visitor = f"192.0.2.{self.visitors % 250 + 1}"
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
            connection.putheader("Host", f"{mode}.example.com")
            connection.putheader("X-Forwarded-For", visitor)
            connection.endheaders()
            response = connection.getresponse()
            response.read()
            if file_hit is not None:
                self.assertEqual(response.getheader("X-File") == "yes", file_hit)
            return response.status, response.getheader("X-Rule") or ""
        finally:
            connection.close()

    def test_file_fragments_match_both_forms_in_every_mode(self) -> None:
        for mode in ("deny", "log", "block"):
            for target in (
                "/%22",
                "/%E2%80%9C",
                "/%E2%80%9D",
                "/%EF%BC%82",
                "/a/%28X%28",
                "/a/%2e%2e%2e/b",
                "/ab;x/c",
                "/%2Dtag",
                "/%24",
                "/%25tag",
                "/%C3%84",
                "/a%23b",
            ):
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(
                        self.ask(target, mode),
                        (200, "deny-paths:log") if mode == "log" else (403, "deny-paths:deny"),
                    )
            for target, hit in (("/a..%5C", True), ("/a%5C", False)):
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(
                        self.ask(target, mode, file_hit=hit),
                        (200, "path-dots:log") if mode == "log" else (400, "path-dots:deny"),
                    )
            for ordinary in ("/ordinary/page", "/x?q=%22", "/%C3%A4", "/%252e%252e%252e/"):
                with self.subTest(mode=mode, ordinary=ordinary):
                    self.assertEqual(self.ask(ordinary, mode), (200, ""))

    def test_what_reads_as_a_denied_path_is_refused_in_the_modes_that_refuse(self) -> None:
        for mode in ("deny", "block"):
            for target in READ_AS_DENIED:
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(self.ask(target, mode), (403, "deny-paths:deny"))

    def test_log_only_lets_the_path_through_and_names_the_list(self) -> None:
        for target in READ_AS_DENIED:
            with self.subTest(target):
                self.assertEqual(self.ask(target, "log"), (200, "deny-paths:log"))

    def test_a_path_that_is_not_a_denied_path_is_served(self) -> None:
        for mode in ("deny", "block", "log"):
            for target in (
                "/",
                "/.envx",
                "/administrator",
                "/a/.env2",
                "/wp-login.phpx",
                "/x/wp-login.php",
            ):
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(self.ask(target, mode), (200, ""))

    def test_a_path_with_dot_segments_or_control_characters_is_refused_as_such(self) -> None:
        for mode in ("deny", "block"):
            for target in REFUSED_AS_PATHS:
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(self.ask(target, mode)[0], 400)

    def test_a_path_that_cannot_be_decoded_is_refused_in_the_modes_that_refuse(self) -> None:
        # PW01: each of these was served (200) before, with no variable set.
        for mode in ("deny", "block"):
            for target in UNREADABLE:
                with self.subTest(mode=mode, target=target):
                    self.assertEqual(self.ask(target, mode), (400, "path-chars:deny"))

    def test_log_only_lets_a_path_that_cannot_be_decoded_through_and_says_so(self) -> None:
        for target in UNREADABLE:
            with self.subTest(target):
                self.assertEqual(self.ask(target, "log"), (200, "path-chars:log"))

    def test_a_request_without_a_path_goes_on_to_the_backend(self) -> None:
        # PWA02: `OPTIONS *` and `CONNECT` have no path for a rule to match, and
        # were answered 400 as a path that cannot be decoded. The test server
        # answers neither method (501): what matters is that it was asked.
        for mode in ("deny", "block", "log"):
            for line in ("OPTIONS * HTTP/1.1", f"CONNECT {mode}.example.com:443 HTTP/1.1"):
                with self.subTest(mode=mode, line=line):
                    self.assertEqual(self.ask_raw(line, mode), (501, ""))

    def ask_raw(self, line: str, mode: str) -> tuple[int, str]:
        """A request line `http.client` would not send as it is, and its status and rule."""

        type(self).visitors += 1
        visitor = f"192.0.2.{self.visitors % 250 + 1}"
        request = (
            f"{line}\r\nHost: {mode}.example.com\r\nX-Forwarded-For: {visitor}\r\n"
            "Connection: close\r\n\r\n"
        )
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as connection:
            connection.sendall(request.encode())
            answer = b""
            while b"\r\n\r\n" not in answer and (piece := connection.recv(4096)):
                answer += piece
        head = answer.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        rule = next(
            (h.split(":", 1)[1].strip() for h in head[1:] if h.lower().startswith("x-rule:")), ""
        )
        return int(head[0].split()[1]), rule


WAF_ENGINE = Path("/usr/sbin/coraza-spoa")
WAF_RULES = Path("/usr/share/haprion/crs")

WAF_OBJECT = """
schema: 1
name: {name}
hostnames: [{name}.example.com]
listen:
  protocol: http
waf:
{waf}
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""
SQLI = "/?q=1'%20OR%201=1--"
ATTACK = "1'%20OR%201=1--"
#
# Each form an exception takes: a rule on every path (the numeric Host), a
# field on one path, a field on every path, the whole request on one path.
#
BLOCKS_WITH_EXCEPTIONS = """  mode: block
  on_engine_error: allow
  exceptions:
    - rule: 920350
    - rule: 942100
      field: ARGS:q
      paths: [/search]
    - rule: 942100
      field: ARGS:token
    - rule: 942100
      field: ARGS:r
      paths: [/]
    - rule: 942100
      paths: [/health]
      by: admin
      at: 2026-10-03T09:10:00Z
    - rule: 930120
      field: ARGS:f
      paths: [/files]
    - rule: 920310
      paths: [/chained]
    - rule: 942440
      field: ARGS:c
    - rule: 911100
  large_bodies: [/upload]"""


#
# An application's plugin, made up for the test (B569): the real ones are the
# rule set's, run by tools/crs-regression. This one turns the engine off on one
# path, so whether it is included, and only on its object, shows in a status.
#
EXAMPLE_PLUGIN = crs.Plugin(
    ahead=(
        "plugins/nextcloud-rule-exclusions-config.conf",
        "plugins/nextcloud-rule-exclusions-before.conf",
    ),
    after=(),
)
EXAMPLE_PLUGIN_FILES = {
    "plugins/nextcloud-rule-exclusions-config.conf": (
        'SecAction "id:9599001,phase:1,pass,nolog,setvar:tx.example_plugin_enabled=1"\n'
    ),
    "plugins/nextcloud-rule-exclusions-before.conf": (
        'SecRule REQUEST_FILENAME "@streq /plugin-off" '
        '"id:9599010,phase:1,pass,nolog,ctl:ruleEngine=Off"\n'
    ),
}
#
# Each rule of the rule set that reads the name of an uploaded file, and a name it
# finds. 932171 reads the field's name only, in characters no exception can hold.
#
UPLOAD_RULES = {
    920120: "a;b.txt",
    920121: "a=b.txt",
    930100: "..%2f..%2fetc",
    930110: "../../x",
    932180: ".htaccess",
    933110: "shell.php",
    933111: "a.php.txt",
    933220: "sess_abcdefghijklmnopqrstuvwxyz",
    944140: "a.jsp",
}
SESSION_NAME = "Sess_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DAV = """  mode: block
  on_engine_error: deny
  exceptions:
    - rule: 920420
      paths: [/dav/cal.ics]"""
CALENDAR = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\nEND:VCALENDAR\r\n"


FORM = "application/x-www-form-urlencoded"
# What a browser sends; without them 920320 and 920300 (level 2) match every request.
CLIENT_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)", "Accept": "text/html"}
MULTIPART = "multipart/form-data; boundary=b"
MULTIPART_TWICE = (
    b'--b\r\nContent-Disposition: form-data; name="a"\r\n'
    b'Content-Disposition: form-data; name="b"\r\n\r\nx\r\n--b--\r\n'
)


def counter_of(rule: int, slot: int = 0) -> int:
    return (3 + slot) * 100000 + rule % 100000


def comparison_rule(judge: int) -> int:
    """The rule that finds a comparison: the judge, or in a rule set before 4.25.3 the one it replaced."""

    installed = crs.installed(WAF_RULES)
    assert installed is not None
    return judge if judge in crs.definitions(installed) else crs.collected_by(judge)


def upload(name: str, more: str) -> bytes:
    """One file part, its field's name and what follows it as they are given."""

    return (
        f'--b\r\nContent-Disposition: form-data; name="{name}"; {more}\r\n'
        "Content-Type: text/plain\r\n\r\nx\r\n--b--\r\n"
    ).encode()


@unittest.skipUnless(
    shutil.which("haproxy") and WAF_ENGINE.is_file() and WAF_RULES.is_dir(),
    "haproxy, the WAF engine or the rule set is not installed here",
)
class WafEngineAnswersInTheRealHaproxy(unittest.TestCase):
    """Fas 21 del B (B232, B233): the generated layer, the installed engine and CRS.

    Three objects: one that only looks, one that blocks and lets rules through
    in each form an exception takes (B234), one that refuses when the engine
    does not answer.
    What the engine said is read back through a response header, the same
    window as the access-rule test; the second class stops nothing and
    starts no engine at all, which is what a stopped engine looks like.
    """

    engine_running = True
    #
    # A listener that accepts the engine's connection and never answers: what
    # a request waits on while its client leaves (26-11-01).
    #
    engine_silent = False
    silent: socket.socket | None = None
    servers: list[ThreadingHTTPServer]
    haproxy: subprocess.Popen[bytes]
    engine: subprocess.Popen[bytes] | None
    engine_log: Path
    directory: tempfile.TemporaryDirectory[str]
    sink: socket.socket
    port: int

    @classmethod
    @spawned.retry_on_taken_port
    def setUpClass(cls) -> None:
        web = free_port()
        cls.servers = [body_server(web)]
        wait_for(web)
        cls.port = free_port()
        engine_port = free_port()
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        objects = {
            "looks": "  mode: log\n  on_engine_error: allow",
            "blocks": BLOCKS_WITH_EXCEPTIONS,
            "closed": "  mode: block\n  on_engine_error: deny",
            # B357: a blocking object that does not say is closed.
            "unsaid": "  mode: block",
            # A4 (B587): an object that only logs lets through, whatever it says.
            "logdeny": "  mode: log\n  on_engine_error: deny",
            # B557: blocks at 1, observes 2, and lets one level-2 rule through.
            "observes": "  mode: block\n  on_engine_error: deny\n  observe: 2\n"
            "  exceptions:\n    - rule: 942440\n      field: ARGS:c",
            # Review 2026-12-06 R01: logs, and observes what the next level finds.
            "observelog": "  mode: log\n  on_engine_error: allow\n  observe: 2",
            # B601: 931130 (a chain that reads what it sets), one exception on a field and
            # one on a path.
            "rfi": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 931130\n      field: ARGS:u\n    - rule: 931130\n      paths: [/whole]",
            # B602: chains whose counters name the member that made the chain hit.
            "chain": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 942440\n      paths: [/whole]\n    - rule: 920450\n      paths: [/hx]\n"
            "    - rule: 942130\n      paths: [/whole]\n    - rule: 932200\n      paths: [/whole]",
            # CRS 4.25.3: the rule that finds a comparison reads what another collected.
            "pairs": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            f"    - rule: {comparison_rule(942133)}\n      field: ARGS:a\n"
            f"    - rule: {comparison_rule(942134)}\n      field: ARGS:c\n"
            f"    - rule: {comparison_rule(942133)}\n      paths: [/whole]",
            # B602: a field with capitals in its key, in the collection that selects by case.
            "mixed": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 932260\n      field: ARGS_NAMES:Base64_Decode",
            # B601: a level 3 rule's counter on an object that blocks at 2 and observes 3.
            "level3": "  mode: block\n  paranoia: 2\n  observe: 3\n  on_engine_error: allow\n"
            "  exceptions:\n    - rule: 920272",
            # B601: 920230 names no field of its own; with and without an exception on one.
            "named": "  mode: block\n  paranoia: 2\n  on_engine_error: allow",
            "namedx": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n"
            "  exceptions:\n    - rule: 920230\n      field: ARGS:q",
            # B605: an exception on a collection its rule reads (ARGS for 942100, ARGS_GET for
            # 921151) and one on a collection it does not (ARGS_GET for 942100).
            "reads": "  mode: block\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 942100\n      field: ARGS_GET:g\n    - rule: 942100\n      field: ARGS:q",
            "readsget": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 921151\n      field: ARGS_GET:h",
            # B605: a field without a key works by the same rule. 942100 reads no QUERY_STRING and
            # no REQUEST_URI; 931110 reads QUERY_STRING.
            "keyless": "  mode: block\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 942100\n      field: QUERY_STRING\n    - rule: 942100\n"
            "      field: REQUEST_URI\n    - rule: 931110\n      field: QUERY_STRING",
            # Pass 42: an upload by its form field, and by the field's own name.
            "uploads": "  mode: block\n  paranoia: 3\n  on_engine_error: allow\n  exceptions:\n"
            + "".join(f"    - rule: {rule}\n      field: FILES:Avatar\n" for rule in UPLOAD_RULES)
            + f"    - rule: 933220\n      field: FILES_NAMES:{SESSION_NAME}",
            # B608: a header works where the rule reads that header (942100 reads User-Agent and
            # Referer), not another; a counted target (920320 counts User-Agent) is no reading.
            "headerua": "  mode: block\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 942100\n      field: REQUEST_HEADERS:User-Agent",
            "headerx": "  mode: block\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 942100\n      field: REQUEST_HEADERS:X-Token",
            "counted": "  mode: block\n  paranoia: 2\n  on_engine_error: allow\n  exceptions:\n"
            "    - rule: 920320\n      field: REQUEST_HEADERS:User-Agent",
            # B569, B573: the same calendar upload, without and with an application.
            "dav": DAV,
            "app": f"{DAV}\n  application: nextcloud",
        }
        installed = crs.installed(WAF_RULES)
        assert installed is not None
        layer = generate(
            [
                load_apart(name, WAF_OBJECT.format(name=name, waf=waf, web=web).encode())
                for name, waf in objects.items()
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": cls.port},
            rule_definitions=crs.definitions(installed),
            waf_plugins={"nextcloud": EXAMPLE_PLUGIN},
            traffic_logging=True,
        )
        waf_files = layer.waf_files

        def local(text: str) -> str:
            return text.replace("/etc/haproxy/waf/", f"{root}/waf/").replace(
                "127.0.0.1:9520", f"127.0.0.1:{engine_port}"
            )

        window = (
            "    option httplog\n"
            "    http-after-response set-header X-Rule %[var(txn.rule)]\n"
            "    http-after-response set-header X-Waf %[var(txn.coraza.rule_ids)]\n"
            "    http-after-response set-header X-Waf-Id %[var(txn.coraza.id)]\n"
            "    http-after-response set-header X-Waf-Error %[var(txn.coraza.error)]\n"
        )
        layer = GeneratedLayer(
            configuration={
                name: local(text.replace("    option httplog\n", window))
                for name, text in layer.configuration.items()
            },
            certificate_lists=layer.certificate_lists,
        )
        (root / "waf" / "crs").mkdir(parents=True)
        for name, text in waf_files.items():
            (root / "waf" / name).write_text(local(text))
        shutil.copy(WAF_RULES / "crs-setup.conf.example", root / "waf" / "crs" / "crs-setup.conf")
        shutil.copytree(WAF_RULES / "rules", root / "waf" / "crs" / "rules")
        (root / "waf" / "crs" / "plugins").mkdir()
        for path, text in EXAMPLE_PLUGIN_FILES.items():
            (root / "waf" / "crs" / path).write_text(text)
        arguments = write_release(root, layer)
        #
        # The traffic record as the nodes write it, read from a socket: the
        # JSON is what the collector and every receiver get, and a value can
        # read one way in a header and another way there (`waf_error`).
        #
        cls.sink = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        cls.sink.bind(str(root / "log.sock"))
        cls.sink.settimeout(0.2)
        frontends = root / "conf.d" / "1000-frontends.cfg"
        frontends.write_text(
            frontends.read_text().replace(
                "log /var/lib/haproxy/dev/haprion-traffic ", f"log {root / 'log.sock'} "
            )
        )
        cls.engine = None
        if cls.engine_running:
            cls.engine_log = root / "engine.log"
            with cls.engine_log.open("wb") as written:
                cls.engine = subprocess.Popen(
                    [str(WAF_ENGINE), "-config", str(root / "waf" / "coraza.yaml")],
                    stdout=written,
                    stderr=subprocess.STDOUT,
                    preexec_fn=spawned.die_with_the_test_run,
                )
            wait_for(engine_port)
        elif cls.engine_silent:
            cls.silent = socket.socket()
            cls.silent.bind(("127.0.0.1", engine_port))
            cls.silent.listen(16)
        binary = shutil.which("haproxy")
        assert binary is not None
        cls.haproxy = start_haproxy(binary, arguments, cls.port)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.haproxy.terminate()
        cls.haproxy.wait(timeout=5)
        if cls.engine is not None:
            cls.engine.terminate()
            cls.engine.wait(timeout=5)
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        cls.sink.close()
        if cls.silent is not None:
            cls.silent.close()
        cls.directory.cleanup()

    def record(self, path: str) -> dict[str, object]:
        """The traffic record of the last request for `path`, as the nodes log it."""

        found: dict[str, object] = {}
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                datagram = self.sink.recv(65536).decode()
            except TimeoutError:
                if found:
                    break
                continue
            entry = json.loads(datagram[datagram.index("{") :])
            if entry.get("path") == path:
                found = entry
        self.assertTrue(found, f"no traffic record for {path}")
        return found

    def ask(
        self,
        target: str,
        *,
        name: str,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        content_type: str = "application/x-www-form-urlencoded",
        method: str | None = None,
    ) -> tuple[int, str, str]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.putrequest(
                method or ("GET" if body is None else "POST"),
                target,
                skip_host=True,
                skip_accept_encoding=True,
            )
            connection.putheader("Host", f"{name}.example.com")
            for header, value in (headers or {}).items():
                connection.putheader(header, value)
            if body is not None:
                connection.putheader("Content-Type", content_type)
                connection.putheader("Content-Length", str(len(body)))
            connection.endheaders()
            if body is not None:
                connection.send(body)
            response = connection.getresponse()
            response.read()
            return (
                response.status,
                response.getheader("X-Rule") or "",
                response.getheader("X-Waf") or "",
            )
        finally:
            connection.close()

    def test_an_application_reads_a_body_no_parser_claims_whole(self) -> None:
        """B573: a calendar upload's lines as form fields are 921150 at level 1; read whole, nothing."""

        calendar = "text/calendar; charset=utf-8"
        status, _rule, rules = self.ask(
            "/dav/cal.ics", name="dav", body=CALENDAR, headers=CLIENT_HEADERS, content_type=calendar
        )
        self.assertEqual(status, 403)
        self.assertIn("921150", rules)
        self.assertEqual(
            self.ask(
                "/dav/cal.ics",
                name="app",
                body=CALENDAR,
                headers=CLIENT_HEADERS,
                content_type=calendar,
            ),
            (200, "", ""),
        )

    def test_an_application_runs_its_plugin_on_its_object_only_and_attacks_are_still_refused(
        self,
    ) -> None:
        """B569: the example plugin turns the engine off on one path; elsewhere level 1 still refuses."""

        self.assertEqual(
            self.ask(f"/plugin-off?q={ATTACK}", name="app", headers=CLIENT_HEADERS)[0], 200
        )
        self.assertEqual(
            self.ask(f"/plugin-off?q={ATTACK}", name="dav", headers=CLIENT_HEADERS)[0], 403
        )
        status, rule, _rules = self.ask(SQLI, name="app", headers=CLIENT_HEADERS)
        self.assertEqual((status, rule), (403, "crs:deny"))

    def test_an_ordinary_request_is_served_and_named_by_nothing(self) -> None:
        for name in ("looks", "blocks", "closed"):
            with self.subTest(name):
                self.assertEqual(self.ask("/?q=hello", name=name), (200, "", ""))

    def test_an_ordinary_request_from_a_client_is_not_observed(self) -> None:
        """Review 2026-12-06 R11: a missing User-Agent is 920320, a level-2 rule, so only a client counts."""

        self.assertEqual(
            self.ask("/?q=hello", name="observes", headers=CLIENT_HEADERS), (200, "", "")
        )

    def test_an_attack_from_a_client_that_half_closes_never_reaches_the_server(self) -> None:
        """26-11-01: `block` + `allow`, healthy engine: 11-15 of 20 got through uninspected.

        The client shuts down writing right after the request; HAProxy sees the
        FIN while the answer is pending (SPOE code 4). That is the client's
        choice, not an engine fault, so `allow` must not apply to it.
        """

        attack = "/half-{n}?q=1'%20UNION%20SELECT%20password%20FROM%20users--%20&x=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
        for name in ("blocks", "closed"):
            with self.subTest(name):
                for number in range(20):
                    path = attack.format(n=f"{name}-{number}")
                    client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
                    try:
                        client.sendall(
                            f"GET {path} HTTP/1.1\r\nHost: {name}.example.com\r\n\r\n".encode()
                        )
                        client.shutdown(socket.SHUT_WR)
                        with contextlib.suppress(OSError):
                            client.recv(200)
                    finally:
                        client.close()
                time.sleep(0.3)
                reached = [
                    seen
                    for seen in self.servers[0].seen  # type: ignore[attr-defined]
                    if seen.startswith(f"/half-{name}-")
                ]
                records: dict[str, dict[str, object]] = {}
                while True:
                    try:
                        datagram = self.sink.recv(65536).decode()
                    except (TimeoutError, BlockingIOError):
                        break
                    entry = json.loads(datagram[datagram.index("{") :])
                    if str(entry.get("path", "")).startswith(f"/half-{name}-"):
                        records[str(entry["path"])] = entry
                # What the refusal promises is about a client that left (code 4).
                # A real engine that took longer than HAProxy waits (code 1, under
                # load) is an engine fault: `closed` refuses it with the 503 and
                # `blocks` lets it through by its own `allow`.
                for entry in records.values():
                    if entry.get("waf_error") == 4:
                        self.assertEqual(entry["rule"], "waf-engine/interrupted:deny", entry)
                        self.assertEqual(entry["status"], -1, entry)
                    elif name == "closed":
                        self.assertIn(entry["rule"], {"crs:deny", "waf-engine:deny"}, entry)
                for path in reached:
                    entry = records.get(path, {})
                    self.assertTrue(entry, f"{path} reached the server unrecorded")
                    self.assertEqual(name, "blocks", f"{path} reached the server: {entry}")
                    self.assertEqual(entry["rule"], "waf-engine:log", entry)
                    self.assertNotEqual(entry["waf_error"], 4, entry)

    def test_a_looking_object_lets_an_attack_through_and_names_the_rules(self) -> None:
        status, rule, rules = self.ask(SQLI, name="looks")
        self.assertEqual((status, rule), (200, "crs:log"))
        self.assertIn("942100", rules.split(","))

    def test_a_blocking_object_refuses_an_attack_in_the_query_and_in_the_body(self) -> None:
        self.assertEqual(self.ask(SQLI, name="blocks")[:2], (403, "crs:deny"))
        status, rule, rules = self.ask(
            "/form", name="blocks", body=b"name=x' UNION SELECT password FROM users--"
        )
        self.assertEqual((status, rule), (403, "crs:deny"))
        self.assertIn("942100", rules.split(","))

    def test_an_attack_in_an_xml_attribute_is_refused_as_one_in_its_text(self) -> None:
        # The rule set's LTS line ships its inspection of attribute values
        # off (GHSA-6jp8-c2w2-x7wr): before B338 the attribute passed with 200.
        attack = "x' UNION SELECT password FROM users--"
        for body in (
            f'<?xml version="1.0"?><order><item note="{attack}">1</item></order>',
            f'<?xml version="1.0"?><order><item note="gift">{attack}</item></order>',
        ):
            with self.subTest(body):
                status, rule, rules = self.ask(
                    "/form", name="blocks", body=body.encode(), content_type="application/xml"
                )
                self.assertEqual((status, rule), (403, "crs:deny"))
                self.assertIn("942100", rules.split(","))
        harmless = b'<?xml version="1.0"?><order><item note="gift">1</item></order>'
        self.assertEqual(
            self.ask("/form", name="blocks", body=harmless, content_type="application/xml")[0], 200
        )

    def test_an_excluded_rule_no_longer_counts(self) -> None:
        # A Host that is an address is CRS 920350; `blocks` has turned it off.
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", "/", headers={"Host": "blocks.example.com"})
        self.assertEqual(connection.getresponse().status, 200)
        connection.close()

    def test_an_exception_lets_through_exactly_what_it_names(self) -> None:
        for target, status in (
            (f"/search?q={ATTACK}", 200),  # the field, on its path
            (f"/search?id={ATTACK}", 403),  # another field on that path
            (f"/other?q={ATTACK}", 403),  # the field on another path
            (f"/search/../admin?q={ATTACK}", 403),  # not /search once normalised
            (f"/search/?q={ATTACK}", 403),
            (f"/%73earch?q={ATTACK}", 200),  # /search once decoded
            (f"/anywhere?token={ATTACK}", 200),  # a field on every path
            (f"/health?a={ATTACK}", 200),  # the whole request on one path
            (f"/health/x?a={ATTACK}", 403),
            #
            # The root (26-10-11): the engine normalises `/` to `//`, and an
            # exception compared with `/` let nothing through on the path
            # most findings are on. Every spelling of the root, and no other.
            #
            (f"/?r={ATTACK}", 200),
            (f"//?r={ATTACK}", 200),
            (f"/./?r={ATTACK}", 200),
            (f"/search/..?r={ATTACK}", 200),
            (f"/search?r={ATTACK}", 403),
            (f"/search/?r={ATTACK}", 403),
            (f"/?q={ATTACK}", 403),  # another field on the root
        ):
            with self.subTest(target):
                self.assertEqual(self.ask(target, name="blocks")[0], status)

    def test_an_exception_works_only_on_a_collection_its_rule_reads(self) -> None:
        """B605: `ARGS_GET:g` on 942100, which reads ARGS, lets nothing through; `ARGS:q` does."""

        for target, status in (
            (f"/?g={ATTACK}", 403),  # 942100 reads ARGS: an ARGS_GET exception does nothing
            (f"/?q={ATTACK}", 200),  # the collection it reads
        ):
            with self.subTest(target):
                self.assertEqual(self.ask(target, name="reads")[0], status)
        for target, status in (
            ("/?h=a%0Ab", 200),  # 921151 reads ARGS_GET: the exception works
            ("/?i=a%0Ab", 403),  # and it is the exception that lets it through
        ):
            with self.subTest(target):
                self.assertEqual(self.ask(target, name="readsget")[0], status)
        rfi = "/?GALLERY_BASEDIR=http://example.com/x"
        for target, name, status in (
            (f"/?q={ATTACK}", "keyless", 403),  # 942100 reads neither: nothing is let through
            (rfi, "keyless", 200),  # 931110 reads QUERY_STRING: the exception works
            (rfi, "reads", 403),  # and it is the exception that lets it through
        ):
            with self.subTest(target=target, name=name):
                self.assertEqual(self.ask(target, name=name)[0], status)
        # B608: the key counts. 942100 reads User-Agent, so that exception works and X-Token does
        # not; 920320 counts User-Agent, which the exception does not take out, so the rule still
        # runs on a request without one.
        agent = {"User-Agent": ATTACK.replace("%20", " ")}
        for name, status in (("headerua", 200), ("headerx", 403)):
            with self.subTest(name=name):
                self.assertEqual(self.ask("/", name=name, headers=agent)[0], status)
        for name in ("counted", "named"):
            with self.subTest(name=name, rule="920320"):
                self.assertIn("920320", self.ask("/", name=name)[2].split(","))
        reads = crs.installed_reads(WAF_RULES)
        assert reads is not None
        self.assertEqual(
            waf_scope.unread_field(920320, "REQUEST_HEADERS:User-Agent", reads) != "", True
        )
        self.assertEqual(waf_scope.unread_field(942100, "REQUEST_HEADERS:User-Agent", reads), "")
        self.assertEqual(waf_scope.unread_field(942100, "REQUEST_HEADERS:user-agent", reads), "")
        self.assertNotEqual(waf_scope.unread_field(942100, "REQUEST_HEADERS:X-Token", reads), "")
        self.assertEqual(waf_scope.unread_field(942100, "ARGS_GET:g", reads) != "", True)
        self.assertEqual(waf_scope.unread_field(942100, "ARGS:q", reads), "")
        self.assertEqual(waf_scope.unread_field(921151, "ARGS_GET:h", reads), "")
        self.assertNotEqual(waf_scope.unread_field(942100, "QUERY_STRING", reads), "")
        self.assertNotEqual(waf_scope.unread_field(942100, "REQUEST_URI", reads), "")
        self.assertEqual(waf_scope.unread_field(931110, "QUERY_STRING", reads), "")

    def matches(self, marker: str, *, counters: bool = False) -> list[tuple[str, dict[str, Any]]]:
        """Every match the engine logged for the request carrying `marker`: the log line and its match.

        Only the counters (3xxxxx, B273) with `counters`; the rule's own lines
        otherwise.
        """

        found: list[tuple[str, dict[str, Any]]] = []
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            found = []
            for line in self.engine_log.read_text(errors="replace").splitlines():
                match = json.loads(line).get("match") if line.startswith("{") else None
                if (
                    isinstance(match, dict)
                    and marker in str(match.get("uri", ""))
                    and (300000 <= match["rule_id"] < 900000) == counters
                ):
                    found.append((line, match))
            if found:
                return found
            time.sleep(0.05)
        return found

    def counted(self, marker: str) -> list[tuple[int, str]]:
        """The counters the engine logged for the request carrying `marker` (B273)."""

        return [
            (match["rule_id"], match.get("data", ""))
            for _, match in self.matches(marker, counters=True)
        ]

    def test_an_exception_counts_what_it_let_through_and_nothing_else(self) -> None:
        """B273: the rule as a counter, narrowed to what the exception names."""

        for target, status, counters in (
            # 942100's exceptions in order: slots 0-3, so 342100, 442100, 542100, 642100.
            (f"/search?q={ATTACK}", 200, {342100}),
            ("/search?q=hello", 200, set()),
            (f"/other?q={ATTACK}", 403, set()),
            (f"/anywhere?token={ATTACK}", 200, {442100}),
            (f"/?r={ATTACK}", 200, {542100}),
            (f"//?r={ATTACK}", 200, {542100}),
            (f"/health?a={ATTACK}", 200, {642100}),
            # A list file the rule set names relative to its rule file.
            ("/files?f=/etc/passwd", None, {330120}),
            ("/elsewhere?f=/etc/passwd", None, set()),
            # A paranoia 2 rule on an object at 1: the rule does not run, nor its counter.
            ("/x?c=a'--", None, set()),
        ):
            with self.subTest(target):
                marker = uuid.uuid4().hex
                joiner = "&" if "?" in target else "?"
                answer = self.ask(f"{target}{joiner}m={marker}", name="blocks")
                if status is not None:
                    self.assertEqual(answer[0], status)
                for counter in counters:
                    self.assertNotIn(str(counter), answer[2], "a counter is not on the record")
                if not counters:
                    time.sleep(0.2)
                self.assertEqual({rule for rule, _ in self.counted(marker)}, counters)

    def test_an_object_that_observes_blocks_at_its_level_and_lets_the_next_through(self) -> None:
        """B557: blocking 1, observing 2, as the prestudy measured against the same engine."""

        status, rule, rules = self.ask(SQLI, name="observes")
        self.assertEqual((status, rule), (403, "crs:deny"))
        self.assertIn("942100", rules.split(","))
        for target, observed in (
            ("/?q=select%20name%20from%20users", "942260"),
            ("/?q=@@version", "942480"),
        ):
            with self.subTest(target=target):
                status, rule, rules = self.ask(target, name="observes")
                # Let through, and the record says only the observed level found it.
                self.assertEqual((status, rule), (200, "crs:observe"))
                self.assertIn(observed, rules.split(","))
                # An object that blocks at 1 and observes nothing does not run it.
                self.assertNotIn(observed, self.ask(target, name="blocks")[2].split(","))

    def test_an_exception_above_the_blocking_level_is_counted_where_it_is_observed(self) -> None:
        """The counter's guard is the level the rule runs at (B557: on the blocking level it counted nothing)."""

        marker = uuid.uuid4().hex[:8]
        status, _, rules = self.ask(f"/?c=abc/*def*/ghi&m={marker}", name="observes")
        self.assertEqual(status, 200)
        self.assertNotIn("942440", rules.split(","))
        self.assertEqual({rule for rule, _ in self.counted(marker)}, {342440})

    def test_a_request_only_an_exception_counter_found_is_named_by_nothing(self) -> None:
        """Review 2026-12-06 R11: the counters (3xxxxx) are not rule IDs on the record, so nothing observed it."""

        marker = uuid.uuid4().hex[:8]
        status, rule, rules = self.ask(
            f"/?c=abc/*def*/ghi&m={marker}", name="observes", headers=CLIENT_HEADERS
        )
        self.assertEqual((status, rule, rules), (200, "", ""))
        self.assertEqual({rule for rule, _ in self.counted(marker)}, {342440})

    def test_a_chained_rule_s_counter_names_the_member_that_made_the_chain_hit(self) -> None:
        """B602: the last link's match names the field, not the first link's last match.

        931130 reads `TX:/rfi_parameter_.*/` in its second link: a parameter
        that holds the object's own address sets a variable and the link skips
        it, yet it was the last the first link matched.
        """

        foreign = "http%3A%2F%2Fevil.example.net%2Fx"
        own = "http%3A%2F%2Frfi.example.com%2Fx"
        for query, field in (
            (f"b={foreign}&zz={own}", "ARGS:b"),
            (f"b={foreign}&x1={own}&x2={own}&x3={own}&x4={own}", "ARGS:b"),
            (f"x1={own}&x2={own}&x3={own}&x4={own}&b={foreign}", "ARGS:b"),
            (f"MyParam={foreign}", "ARGS:MyParam"),
            # A name that holds an `=` is no field an exception could name.
            (f"a%3Db={foreign}", ""),
        ):
            #
            # The engine takes the members in no order a request fixes, so a
            # wrong member is named by chance in some of the requests.
            #
            for attempt in range(5):
                with self.subTest(query, attempt=attempt):
                    marker = uuid.uuid4().hex[:12]
                    self.ask(f"/whole?{query}&m={marker}", name="rfi", headers=CLIENT_HEADERS)
                    [row] = self.collected(marker, counters=True)
                    # The member as the request wrote it; in lower case from an engine before 0.9.2.
                    self.assertEqual(row[6], 431130)
                    self.assertIn(row[7], (field, field.replace("MyParam", "myparam")))

    def test_the_rule_set_s_own_931130_names_the_member_that_made_it_hit(self) -> None:
        foreign = "http%3A%2F%2Fevil.example.net%2Fx"
        own = "http%3A%2F%2Fnamed.example.com%2Fx"
        for query, field in (
            (f"b={foreign}&zz={own}", "ARGS:b"),
            (f"b={foreign}&x1={own}&x2={own}&x3={own}&x4={own}", "ARGS:b"),
        ):
            for attempt in range(5):
                with self.subTest(query, attempt=attempt):
                    marker = uuid.uuid4().hex[:12]
                    answer = self.ask(f"/?{query}&m={marker}", name="named", headers=CLIENT_HEADERS)
                    self.assertEqual(answer[0], 403)
                    rows = {row[6]: row[7] for row in self.collected(marker, counters=False)}
                    self.assertEqual(rows[931130], field)

    def test_a_chain_over_what_the_first_link_matched_counts_only_what_the_rule_would(self) -> None:
        """B602: the guards stood first and `MATCHED_VARS` held the path they matched.

        942440 does not hit a value that is all of `[-0-9A-Za-z_]`; the counter
        counted it, with `REQUEST_FILENAME` as the field.
        """

        marker = uuid.uuid4().hex[:12]
        self.ask(f"/whole?a=x--y-&m={marker}", name="chain", headers=CLIENT_HEADERS)
        time.sleep(0.3)
        self.assertEqual(self.counted(marker), [])
        for query in ("c=1/*x&a=x--y-", "a=x--y-&c=1/*x"):
            for attempt in range(4):
                with self.subTest(query, attempt=attempt):
                    marker = uuid.uuid4().hex[:12]
                    self.ask(f"/whole?{query}&m={marker}", name="chain", headers=CLIENT_HEADERS)
                    rows = [r for r in self.collected(marker, counters=True) if r[6] == 342440]
                    self.assertEqual([(row[7], row[8]) for row in rows], [("ARGS:c", "1/*x")])

    def test_a_chain_decided_on_the_first_link_s_last_match_names_that_match(self) -> None:
        """B602: 942130 compares captures of the first link's last match; whichever was last, it is named."""

        for _ in range(4):
            marker = uuid.uuid4().hex[:12]
            self.ask(f"/whole?a=1=1&b=1=2&m={marker}", name="chain", headers=CLIENT_HEADERS)
            time.sleep(0.2)
            fields = {row[7] for row in self.collected(marker, counters=True) if row[6] == 342130}
            self.assertLessEqual(fields, {"ARGS:a"}, fields)

    def test_a_chain_over_header_names_gives_no_field(self) -> None:
        marker = uuid.uuid4().hex[:12]
        self.ask(f"/hx?m={marker}", name="chain", headers={**CLIENT_HEADERS, "Proxy": "a"})
        [row] = [r for r in self.collected(marker, counters=True) if r[6] == 320450]
        self.assertEqual(row[7], "")
        [(_, data)] = [d for d in self.counted(marker) if d[0] == 320450]
        self.assertEqual(data, "TX:hc320450_v0_proxy=TX:hc320450_v0_proxy=/proxy/")

    def test_a_rule_that_judges_what_another_collected_is_named_excepted_and_counted(self) -> None:
        equal, unequal = comparison_rule(942133), comparison_rule(942134)

        def findings(query: str, name: str, *, counters: bool, path: str = "/") -> object:
            marker = uuid.uuid4().hex[:12]
            answer = self.ask(f"{path}?{query}&m={marker}", name=name, headers=CLIENT_HEADERS)
            rows = self.collected(marker, counters=counters)
            return answer[0], sorted({(row[6], row[7]) for row in rows})

        for query, rule, field in (
            ("a=1=1", equal, "ARGS:a"),
            ("Aa=1=2&b=1=1", equal, "ARGS:b"),
            ("c=x+is+not+y", unequal, "ARGS:c"),
        ):
            with self.subTest(query):
                self.assertEqual(findings(query, "named", counters=False), (403, [(rule, field)]))
        for query, path, status, counted in (
            ("a=1=1", "/", 200, [(counter_of(equal), "ARGS:a")]),
            ("c=x+is+not+y", "/", 200, [(counter_of(unequal), "ARGS:c")]),
            ("b=1=1", "/whole", 200, [(counter_of(equal, 1), "ARGS:b")]),
            # What the rule would not have found is not counted, and another field is refused.
            ("a=1=2", "/", 200, []),
            ("b=1=1", "/", 403, []),
        ):
            with self.subTest(query, path=path):
                self.assertEqual(
                    findings(query, "pairs", counters=True, path=path), (status, counted)
                )

    def test_a_counter_selects_a_key_with_capitals_in_every_spelling_of_it(self) -> None:
        """B602: `ARGS_NAMES:Base64_Decode` selected nothing in the counter, and the exception took both."""

        for sent in ("Base64_Decode", "base64_decode", "BASE64_DECODE"):
            with self.subTest(sent):
                marker = uuid.uuid4().hex[:12]
                answer = self.ask(f"/?{sent}=1&m={marker}", name="mixed", headers=CLIENT_HEADERS)
                self.assertEqual(answer[0], 403)  # 932236 is not excepted
                counters = {row[6]: row[7] for row in self.collected(marker, counters=True)}
                self.assertEqual(counters, {332260: f"ARGS_NAMES:{sent}"})

    def test_a_name_with_an_equals_sign_is_no_field(self) -> None:
        """B602: `a%3Db` is the parameter `a=b`; `ARGS:a` is another one."""

        marker = uuid.uuid4().hex[:12]
        self.assertEqual(
            self.ask(f"/?a%3Db=%2541&m={marker}", name="named", headers=CLIENT_HEADERS)[0], 200
        )
        [row] = self.collected(marker, counters=False)
        self.assertEqual((row[6], row[7], row[8]), (920230, "", "%41"))

    def test_a_counter_reads_what_the_rule_set_initialises(self) -> None:
        """911100 compares the method to `tx.allowed_methods`, which 901 sets.

        Ahead of 901 the list was empty and the counter counted every request
        (2026-10-31, an Immich object let through by method).
        """

        for method, counters in (("GET", set()), ("POST", set()), ("PUT", {311100})):
            with self.subTest(method):
                marker = uuid.uuid4().hex
                answer = self.ask(
                    f"/m?m={marker}",
                    name="blocks",
                    method=method,
                    body=b"" if method != "GET" else None,
                )
                # Let through: the test server has no PUT (501), the engine no say.
                self.assertNotEqual(answer[0], 403)
                self.assertEqual(answer[1], "")
                if not counters:
                    time.sleep(0.2)
                self.assertEqual({rule for rule, _ in self.counted(marker)}, counters)

    def test_a_counter_says_where_it_found_what_it_counted(self) -> None:
        marker = uuid.uuid4().hex
        self.ask(f"/search?q={ATTACK}&m={marker}", name="blocks")
        [(rule, data)] = self.counted(marker)
        self.assertEqual(rule, 342100)
        self.assertEqual(data, f"ARGS:q=ARGS:q={ATTACK.replace('%20', ' ')}")

    def collected(self, marker: str, *, counters: bool) -> list[tuple[Any, ...]]:
        """The rows the collector makes of what the engine logged for `marker`."""

        rows = [
            _waf_row("alpha", "node-a", 1_700_000_000_000_000, f"s=0;i={n:x};b=1;m=1;t=1;x=1", line)
            for n, (line, _) in enumerate(self.matches(marker, counters=counters), 1)
        ]
        return [row for row in rows if row is not None]

    def test_a_chained_rule_s_counter_counts_what_the_rule_sets_for_its_own_later_link(
        self,
    ) -> None:
        """B601: 931130's counter lost its `setvar` (a macro in the name) and never counted.

        Kept under the rule's own name it blocked what the rule lets through
        (the later link's `TX:/rfi_parameter_.*/` read the counter's variable),
        so the counter sets its own: a field exception counts, a path exception
        counts, and a request the rule does not refuse stays 200 (measured 403
        with the shared name).
        """

        foreign = "http%3A%2F%2Fevil.example.net%2Fx"
        own = "http%3A%2F%2Frfi.example.com%2Fx"
        for target, status, counters in (
            (f"/?u={foreign}", 200, {331130}),
            (f"/whole?v={foreign}", 200, {431130}),
            (f"/?w={foreign}", 403, set()),
            (f"/?u={foreign}&w={own}", 200, {331130}),
            (f"/?w={own}", 200, set()),
        ):
            with self.subTest(target):
                marker = uuid.uuid4().hex[:12]
                answer = self.ask(
                    f"{target}{'&' if '?' in target else '?'}m={marker}",
                    name="rfi",
                    headers=CLIENT_HEADERS,
                )
                self.assertEqual(answer[0], status)
                if not counters:
                    time.sleep(0.2)
                self.assertEqual({rule for rule, _ in self.counted(marker)}, counters)

    def test_a_chained_rule_s_counter_names_the_field_it_found(self) -> None:
        """B601: the field a path exception let through, which the collector reads for *Edit*."""

        marker = uuid.uuid4().hex[:12]
        foreign = "http%3A%2F%2Fevil.example.net%2Fx"
        self.ask(f"/whole?v={foreign}&m={marker}", name="rfi", headers=CLIENT_HEADERS)
        [row] = self.collected(marker, counters=True)
        self.assertEqual((row[6], row[7]), (431130, "ARGS:v"))

    def test_a_counter_carries_the_level_of_its_rule(self) -> None:
        """B601: an untagged counter was a blocking match; a level 3 rule on an object at 2 is observed."""

        marker = uuid.uuid4().hex[:12]
        self.ask(f"/?k=%C3%A9&m={marker}", name="level3", headers=CLIENT_HEADERS)
        counters = [match for _, match in self.matches(marker, counters=True)]
        self.assertEqual({match["rule_id"] for match in counters}, {320272})
        self.assertIn("paranoia-level/3", counters[0]["tags"])
        [row] = self.collected(marker, counters=True)
        self.assertTrue(row[12], "the counter of a level 3 rule was stored as blocking")

    def test_a_rule_that_names_no_field_logs_the_one_it_found(self) -> None:
        """B601: 920230 looks in every argument and said nothing of which; the page could only offer the rule.

        The score stays as it was: one hit is 3 of 5, two refuse; an exception
        on the field lets its argument through and counts the other.
        """

        marker = uuid.uuid4().hex[:12]
        self.assertEqual(
            self.ask(f"/?q=%2541&m={marker}", name="named", headers=CLIENT_HEADERS)[0], 200
        )
        [row] = self.collected(marker, counters=False)
        self.assertEqual((row[6], row[7], row[8]), (920230, "ARGS:q", "%41"))
        self.assertEqual(
            self.ask("/?q=%2541&r=%2542", name="named", headers=CLIENT_HEADERS)[0], 403
        )
        self.assertEqual(
            self.ask("/?q=%2541&r=%2542", name="namedx", headers=CLIENT_HEADERS)[0], 200
        )
        marker = uuid.uuid4().hex[:12]
        self.ask(f"/?q=%2541&m={marker}", name="namedx", headers=CLIENT_HEADERS)
        [row] = self.collected(marker, counters=True)
        self.assertEqual((row[6], row[7]), (320230, "ARGS:q"))

    def test_a_notice_rule_is_logged_and_so_becomes_a_finding(self) -> None:
        """26-10-11: at `warn` the engine scored 920310 and never logged it."""

        marker = uuid.uuid4().hex
        self.ask(f"/plain?m={marker}", name="blocks", headers={"Accept": "", "User-Agent": "probe"})
        deadline = time.monotonic() + 2
        logged: set[int] = set()
        while time.monotonic() < deadline and 920310 not in logged:
            logged = {
                json.loads(line)["match"]["rule_id"]
                for line in self.engine_log.read_text(errors="replace").splitlines()
                if line.startswith('{"') and '"match"' in line and marker in line
            }
            time.sleep(0.05)
        self.assertIn(920310, logged)

    def test_a_chained_rule_counts_through_its_chain(self) -> None:
        # 920310: an empty Accept header, from a client that is no browser.
        marker = uuid.uuid4().hex
        self.ask(
            f"/chained?m={marker}", name="blocks", headers={"Accept": "", "User-Agent": "probe"}
        )
        self.assertEqual({rule for rule, _ in self.counted(marker)}, {320310})
        marker = uuid.uuid4().hex
        self.ask(f"/chained?m={marker}", name="blocks", headers={"Accept": "text/html"})
        time.sleep(0.2)
        self.assertEqual(self.counted(marker), [])

    def test_a_body_the_engine_could_not_read_to_its_end_is_refused_in_block(self) -> None:
        # Review 2026-10-04 F1: padding before the attack carried it past `block`.
        padded = b"pad=" + b"a" * 20_000 + b"&name=x' UNION SELECT password FROM users--"
        self.assertEqual(self.ask("/form", name="blocks", body=padded)[:2], (413, "waf-body:deny"))
        self.assertEqual(
            self.ask("/form", name="blocks", body=b"pad=" + b"a" * 1_000)[:2], (200, "")
        )
        self.assertEqual(self.ask("/form", name="looks", body=padded)[:2], (200, "waf-body:log"))

    def test_a_cut_body_stays_named_in_log_when_the_observed_level_found_something_too(
        self,
    ) -> None:
        """Review 2026-12-06 R01: `crs:observe` took the place of `waf-body:log`."""

        padded = b"q=@@version&pad=" + b"a" * 20_000
        status, rule, rules = self.ask("/form", name="observelog", body=padded)
        self.assertEqual((status, rule), (200, "waf-body:log"))
        # The engine did find it: the name is what changed, not the answer.
        self.assertIn("942480", rules.split(","))
        # Without a cut body it is observed, so the mark still works here.
        self.assertEqual(
            self.ask("/form", name="observelog", body=b"q=@@version")[:2], (200, "crs:observe")
        )

    def test_a_large_body_path_lets_it_through_with_what_fitted_inspected(self) -> None:
        padded = b"pad=" + b"a" * 20_000
        for target in ("/upload", "/upload/x", "//upload/x"):
            with self.subTest(target):
                self.assertEqual(self.ask(target, name="blocks", body=padded)[:2], (200, ""))
        self.assertEqual(self.ask("/uploads", name="blocks", body=padded)[0], 413)
        early = b"name=x' UNION SELECT password FROM users--&pad=" + b"a" * 20_000
        self.assertEqual(self.ask("/upload", name="blocks", body=early)[:2], (403, "crs:deny"))

    def test_a_dot_segment_cannot_borrow_a_large_body_path(self) -> None:
        """B335: `/upload/../admin` would carry a body inspected in part to `/admin`."""

        padded = b"pad=" + b"a" * 20_000
        for target in ("/upload/./x", "/upload/%2e/x", "/upload\\x", "/upload%5Cx"):
            with self.subTest(target):
                self.assertEqual(
                    self.ask(target, name="blocks", body=padded)[:2], (413, "waf-body:deny")
                )

    def test_what_the_engine_could_not_read_is_judged_as_the_rule_set_judges(self) -> None:
        """Security review S04: refused in `block`, let through and named in `log`."""

        many = "&".join(f"a{index}=1" for index in range(1001))
        for label, target, body, content_type, rule in (
            ("broken JSON", "/api", b'{"a":', "application/json", "190002"),
            ("arguments past the limit", "/form", many.encode(), FORM, "190005"),
            ("arguments past the limit in the query", f"/q?{many}", None, FORM, "190004"),
            ("malformed upload", "/form", MULTIPART_TWICE, MULTIPART, "190003"),
            (
                "a file name in a character set the rules do not read",
                "/form",
                upload("a", "filename=\"a.txt\"; filename*=ibm037''%81"),
                MULTIPART,
                "190007",
            ),
            (
                "a file name inside the field's name",
                "/form",
                upload("a; filename=b.txt; ", 'filename="a.txt"'),
                MULTIPART,
                "190016",
            ),
            ("broken JSON, a mark ahead", "/api", b'{"a":', ";application/json", "190002"),
        ):
            with self.subTest(label):
                status, verdict, rules = self.ask(
                    target, name="blocks", body=body, content_type=content_type
                )
                self.assertEqual((status, verdict), (403, "crs:deny"))
                self.assertIn(rule, rules.split(","))
                status, verdict, rules = self.ask(
                    target, name="looks", body=body, content_type=content_type
                )
                self.assertEqual((status, verdict), (200, "crs:log"))
                self.assertIn(rule, rules.split(","))
        for body, content_type in (
            (b'{"a": 1}', "application/json"),
            (b"a=1", FORM),
            (upload("a", 'filename="a.txt"'), MULTIPART),
            (upload("a", "filename=\"a.txt\"; filename*=UTF-8''%C3%A5.txt"), MULTIPART),
        ):
            with self.subTest(body=body):
                self.assertEqual(
                    self.ask("/api", name="blocks", body=body, content_type=content_type),
                    (200, "", ""),
                )

    def test_an_exception_for_an_uploads_field_lets_that_field_through_and_no_other(self) -> None:
        def sent(name: str, field: str, file: str) -> tuple[int, set[int]]:
            status, _verdict, rules = self.ask(
                "/form",
                name=name,
                body=upload(field, f'filename="{file}"'),
                headers=CLIENT_HEADERS,
                content_type=MULTIPART,
            )
            return status, {int(rule) for rule in rules.split(",") if rule}

        for rule, file in UPLOAD_RULES.items():
            with self.subTest(rule=rule):
                # A key is matched without regard to case, as for every collection.
                for field in ("Avatar", "avatar"):
                    self.assertEqual(sent("uploads", field, file), (200, set()))
                status, rules = sent("uploads", "other", file)
                self.assertEqual(status, 403)
                self.assertIn(rule, rules)
        self.assertEqual(sent("uploads", SESSION_NAME, "a.txt"), (200, set()))
        self.assertEqual(sent("uploads", f"{SESSION_NAME}2", "a.txt")[0], 403)

    def test_an_upload_is_logged_and_counted_by_its_field(self) -> None:
        for name, field, file, counters, rules in (
            ("named", "Avatar", "shell.php", False, {933110}),
            # 920120 names no field in its own text; the generator gives it one that does.
            ("named", "Avatar", "a=b.txt", False, {920120, 920121}),
            ("uploads", "Avatar", "shell.php", True, {counter_of(933110)}),
            ("uploads", "Avatar", "a=b.txt", True, {counter_of(920120), counter_of(920121)}),
        ):
            with self.subTest(name=name, file=file):
                marker = uuid.uuid4().hex[:12]
                self.ask(
                    f"/form?m={marker}",
                    name=name,
                    body=upload(field, f'filename="{file}"'),
                    headers=CLIENT_HEADERS,
                    content_type=MULTIPART,
                )
                rows = [
                    row
                    for row in self.collected(marker, counters=counters)
                    if counters or row[6] in UPLOAD_RULES
                ]
                self.assertEqual({row[6] for row in rows}, rules)
                self.assertEqual({(row[7], row[8]) for row in rows}, {(f"FILES:{field}", file)})
        marker = uuid.uuid4().hex[:12]
        self.ask(
            f"/form?m={marker}",
            name="uploads",
            body=upload(SESSION_NAME, 'filename="a.txt"'),
            headers=CLIENT_HEADERS,
            content_type=MULTIPART,
        )
        [row] = self.collected(marker, counters=True)
        self.assertEqual((row[6], row[7]), (counter_of(933220, 1), f"FILES_NAMES:{SESSION_NAME}"))

    def test_a_body_cut_on_a_large_body_path_is_not_refused_as_unreadable(self) -> None:
        cut = b'{"a": "' + b"x" * 20_000 + b'"}'
        self.assertEqual(
            self.ask("/upload", name="blocks", body=cut, content_type="application/json"),
            (200, "", ""),
        )
        # Whole, and still broken: the path does not excuse it.
        self.assertEqual(
            self.ask("/upload", name="blocks", body=b'{"a":', content_type="application/json")[:2],
            (403, "crs:deny"),
        )
        # The mark is HAProxy's: a client's own copy changes nothing.
        self.assertEqual(
            self.ask(
                "/api",
                name="blocks",
                body=b'{"a":',
                content_type="application/json",
                headers={"X-Haprion-Body-Cut": "1"},
            )[:2],
            (403, "crs:deny"),
        )

    def test_an_upload_cut_on_a_large_body_path_is_not_refused_as_unreadable(self) -> None:
        # A photo upload: multipart, far past the buffer, its closing boundary
        # never reaching the engine. Measured 2026-10-31 against a real object.
        cut = (
            b'--b\r\nContent-Disposition: form-data; name="assetData"; filename="a.jpg"\r\n'
            b"Content-Type: image/jpeg\r\n\r\n" + b"x" * 20_000 + b"\r\n--b--\r\n"
        )
        self.assertEqual(
            self.ask("/upload", name="blocks", body=cut, content_type=MULTIPART),
            (200, "", ""),
        )
        # Whole, and still broken: the path does not excuse it.
        self.assertEqual(
            self.ask("/upload", name="blocks", body=MULTIPART_TWICE, content_type=MULTIPART)[:2],
            (403, "crs:deny"),
        )

    def test_the_engine_hands_its_transaction_id_back_to_haproxy(self) -> None:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        connection.request("GET", SQLI, headers={"Host": "looks.example.com"})
        response = connection.getresponse()
        response.read()
        connection.close()
        # `<object>.p<blocking level>.<uuid>` (B557), set by HAProxy, taken by
        # the engine and handed back.
        self.assertRegex(
            response.getheader("X-Waf-Id") or "",
            "^looks\\.p1\\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$",
        )

    def test_an_answered_request_records_no_error(self) -> None:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/answered", headers={"Host": "looks.example.com"})
            connection.getresponse().read()
        finally:
            connection.close()
        self.assertEqual(self.record("/answered")["waf_error"], "")

    def test_the_record_says_where_the_request_went(self) -> None:
        """A1: the address HAProxy connected to, which a later change of the pool cannot move."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/where", headers={"Host": "looks.example.com"})
            connection.getresponse().read()
        finally:
            connection.close()
        entry = self.record("/where")
        self.assertEqual(entry["server_address"], "127.0.0.1")
        self.assertIsInstance(entry["server_port"], int)

    def test_the_record_says_how_the_session_ended(self) -> None:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/ended", headers={"Host": "looks.example.com"})
            connection.getresponse().read()
        finally:
            connection.close()
        self.assertEqual(self.record("/ended")["termination"], "--")


class WafEngineThatDoesNotAnswer(WafEngineAnswersInTheRealHaproxy):
    """The same layer with no engine: `on_engine_error` decides (B232)."""

    engine_running = False

    def test_a_rule_that_judges_what_another_collected_is_named_excepted_and_counted(self) -> None:
        self.skipTest("the engine is not running")

    def test_what_the_engine_could_not_read_is_judged_as_the_rule_set_judges(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_application_reads_a_body_no_parser_claims_whole(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_application_runs_its_plugin_on_its_object_only_and_attacks_are_still_refused(
        self,
    ) -> None:
        self.skipTest("the engine is not running")

    def test_a_body_cut_on_a_large_body_path_is_not_refused_as_unreadable(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_upload_cut_on_a_large_body_path_is_not_refused_as_unreadable(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_ordinary_request_is_served_and_named_by_nothing(self) -> None:
        self.assertEqual(self.ask("/?q=hello", name="looks"), (200, "waf-engine:log", ""))

    def test_an_answered_request_records_no_error(self) -> None:
        self.skipTest("the engine is not running")

    def test_the_record_says_why_the_engine_gave_no_answer(self) -> None:
        """`waf_error` in the traffic record: HAProxy's SPOE code for this request."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/", headers={"Host": "looks.example.com"})
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        # 257 on 3.4.7 (256 + SPOP's I/O error): nothing listens. A timeout is 1.
        self.assertRegex(response.getheader("X-Waf-Error") or "", "^[0-9]+$")

    def test_the_record_carries_the_code_not_just_that_there_was_one(self) -> None:
        """The JSON record has the number: HAProxy 3.4 types the variable bool.

        `set-on-error` stores the code in a sample typed boolean (flt_spoe.c),
        so a header prints 257 while `%{+json}` writes `true` - which is what
        the nodes logged on 2026-10-31, and said nothing about why.
        """

        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request("GET", "/why", headers={"Host": "looks.example.com"})
            connection.getresponse().read()
        finally:
            connection.close()
        self.assertEqual(self.record("/why")["waf_error"], 257)

    def test_a_looking_object_lets_an_attack_through_and_names_the_rules(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_attack_from_a_client_that_half_closes_never_reaches_the_server(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_blocking_object_refuses_an_attack_in_the_query_and_in_the_body(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_attack_in_an_xml_attribute_is_refused_as_one_in_its_text(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_excluded_rule_no_longer_counts(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_exception_lets_through_exactly_what_it_names(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_exception_works_only_on_a_collection_its_rule_reads(self) -> None:
        self.skipTest("the engine is not running")

    def test_the_engine_hands_its_transaction_id_back_to_haproxy(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_body_the_engine_could_not_read_to_its_end_is_refused_in_block(self) -> None:
        padded = b"pad=" + b"a" * 20_000
        # Unread by an engine that is not there either way; the record says why first.
        self.assertEqual(self.ask("/form", name="looks", body=padded)[:2], (200, "waf-engine:log"))
        self.assertEqual(self.ask("/form", name="blocks", body=padded)[:2], (413, "waf-body:deny"))

    def test_a_large_body_path_lets_it_through_with_what_fitted_inspected(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_exception_counts_what_it_let_through_and_nothing_else(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_counter_says_where_it_found_what_it_counted(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_counter_reads_what_the_rule_set_initialises(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chained_rule_s_counter_counts_what_the_rule_sets_for_its_own_later_link(
        self,
    ) -> None:
        self.skipTest("the engine is not running")

    def test_a_chained_rule_s_counter_names_the_field_it_found(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chained_rule_s_counter_names_the_member_that_made_the_chain_hit(self) -> None:
        self.skipTest("the engine is not running")

    def test_the_rule_set_s_own_931130_names_the_member_that_made_it_hit(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chain_over_what_the_first_link_matched_counts_only_what_the_rule_would(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chain_decided_on_the_first_link_s_last_match_names_that_match(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chain_over_header_names_gives_no_field(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_name_with_an_equals_sign_is_no_field(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_counter_selects_a_key_with_capitals_in_every_spelling_of_it(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_counter_carries_the_level_of_its_rule(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_exception_for_an_uploads_field_lets_that_field_through_and_no_other(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_upload_is_logged_and_counted_by_its_field(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_rule_that_names_no_field_logs_the_one_it_found(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_chained_rule_counts_through_its_chain(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_notice_rule_is_logged_and_so_becomes_a_finding(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_object_that_observes_blocks_at_its_level_and_lets_the_next_through(self) -> None:
        # Observing changes nothing about an engine that does not answer: closed refuses.
        self.assertEqual(self.ask("/?q=@@version", name="observes"), (503, "waf-engine:deny", ""))

    def test_an_exception_above_the_blocking_level_is_counted_where_it_is_observed(self) -> None:
        self.skipTest("the engine is not running")

    def test_an_ordinary_request_from_a_client_is_not_observed(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_request_only_an_exception_counter_found_is_named_by_nothing(self) -> None:
        self.skipTest("the engine is not running")

    def test_a_cut_body_stays_named_in_log_when_the_observed_level_found_something_too(
        self,
    ) -> None:
        self.skipTest("the engine is not running")

    def test_open_lets_through_and_says_so_closed_refuses(self) -> None:
        self.assertEqual(self.ask(SQLI, name="blocks"), (200, "waf-engine:log", ""))
        self.assertEqual(self.ask(SQLI, name="closed"), (503, "waf-engine:deny", ""))

    def test_a_blocking_object_that_does_not_say_is_closed(self) -> None:
        """B357: a WAF that lets everything through while it blocks is no control."""

        self.assertEqual(self.ask("/?q=hello", name="unsaid"), (503, "waf-engine:deny", ""))

    def test_a_request_refused_before_a_server_records_no_address(self) -> None:
        """A1: `<NOSRV>` has no address; HAProxy writes it empty, as the collector reads it."""

        self.ask("/nowhere", name="closed")
        entry = self.record("/nowhere")
        self.assertEqual(
            (entry["server"], entry["server_address"], entry["server_port"]), ("<NOSRV>", "", "")
        )

    def test_an_object_that_only_logs_lets_through_whatever_it_says(self) -> None:
        """A4 (B587): it refuses nothing when the engine answers, so nothing when it does not."""

        self.assertEqual(self.ask("/?q=hello", name="logdeny"), (200, "waf-engine:log", ""))
        self.assertEqual(self.ask("/?q=hello", name="looks"), (200, "waf-engine:log", ""))

    def test_the_answer_comes_at_once_not_after_the_processing_timeout(self) -> None:
        # Review 2026-10-04 F4: retried connections waited out the 500 ms timeout.
        for name in ("blocks", "closed"):
            with self.subTest(name):
                started = time.monotonic()
                self.ask("/?q=hello", name=name)
                self.assertLess(time.monotonic() - started, 0.25)


class WafEngineThatNeverAnswers(WafEngineThatDoesNotAnswer):
    """The client leaves while the engine is being asked (26-11-01).

    Measured in production: 477 requests of one hour were logged `waf-engine:deny`
    with `waf_error` 4, the engine silent. The engine here accepts and says
    nothing, and the client closes after a tenth of a second - inside HAProxy's
    wait for the answer - so the record must name it as the client leaving.
    """

    engine_silent = True

    #
    # Whether HAProxy sees the client go before its own 500 ms timeout is its
    # event loop's to decide, and under load it often does not (measured with
    # 40 busy processes on 8 cores: from 1 of 8 to 7 of 8 requests ended in
    # code 1). Eight requests were taken to be enough, and sometimes were not.
    # So the clients go on leaving until HAProxy has seen two of them go, and
    # the limit is high enough that a proxy that never names it fails.
    #
    ATTEMPTS_AT_LEAST = 8
    ATTEMPTS_AT_MOST = 80
    SEEN_LEAVING = 2

    def leave(self, host: str, name: str, how: str) -> list[dict[str, object]]:
        """Clients that leave after a tenth of a second, and their records.

        `how` is `reset` (RST) or `half` (the request sent, then writing shut
        down - the case a missing refusal would forward to the server).
        HAProxy does not always notice the close before its own 500 ms
        timeout (code 1), so one request cannot prove a code 4: the clients
        keep coming until `SEEN_LEAVING` of them were seen to leave.
        """

        entries: list[dict[str, object]] = []
        seen = 0
        while len(entries) < self.ATTEMPTS_AT_LEAST or (
            seen < self.SEEN_LEAVING and len(entries) < self.ATTEMPTS_AT_MOST
        ):
            path = f"/{name}-{len(entries)}"
            client = socket.create_connection(("127.0.0.1", self.port), timeout=5)
            try:
                client.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                if how == "half":
                    client.shutdown(socket.SHUT_WR)
                else:
                    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                time.sleep(0.1)
            finally:
                client.close()
            entries.append(self.record(path))
            seen += entries[-1]["waf_error"] == 4
        return entries

    def reached_the_server(self, name: str) -> list[str]:
        time.sleep(0.2)
        return [path for path in self.servers[0].seen if path.startswith(f"/{name}-")]  # type: ignore[attr-defined]

    def check(self, entries: list[dict[str, object]], left: str, timed_out: str) -> None:
        codes = {entry["waf_error"] for entry in entries}
        self.assertIn(4, codes, f"no client was seen leaving: {codes}")
        for entry in entries:
            expected = left if entry["waf_error"] == 4 else timed_out
            self.assertEqual(entry["rule"], expected, entry)

    def test_a_client_that_left_is_closed_on_without_an_answer_and_reaches_nothing(self) -> None:
        """26-11-01: `reject`, not the 503 nobody gets and not nothing - a half-close got through."""

        for how in ("reset", "half"):
            with self.subTest(how):
                name = f"left-closed-{how}"
                entries = self.leave("closed.example.com", name, how)
                self.assertEqual(self.reached_the_server(name), [])
                self.check(entries, "waf-engine/interrupted:deny", "waf-engine:deny")
                for entry in entries:
                    self.assertEqual(entry["status"], -1 if entry["waf_error"] == 4 else 503, entry)

    def test_a_client_that_left_is_named_so_where_the_object_lets_it_through(self) -> None:
        entries = self.leave("looks.example.com", "left-looks", "reset")
        self.check(entries, "waf-engine/interrupted:log", "waf-engine:log")

    def test_a_client_that_stays_is_named_as_before(self) -> None:
        """The engine's timeout is code 1, not 4: the old name stays."""

        connection = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", "/stays", headers={"Host": "closed.example.com"})
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 503)
        entry = self.record("/stays")
        self.assertNotEqual(entry["waf_error"], 4)
        self.assertEqual(entry["rule"], "waf-engine:deny")


for _name in [n for n in dir(WafEngineThatDoesNotAnswer) if n.startswith("test_")]:
    setattr(
        WafEngineThatNeverAnswers,
        _name,
        unittest.skip("the engine never answers")(lambda self: None),
    )
del _name


class EachExceptionHasACounter(unittest.TestCase):
    """B273: the rule as written, narrowed to the exception, logging and scoring nothing."""

    DEFINITIONS = {
        942100: crs.Definition(
            942100,
            (
                crs.Link(
                    "ARGS|ARGS_NAMES",
                    "@detectSQLi",
                    (
                        "id:942100",
                        "phase:2",
                        "block",
                        "capture",
                        "t:none",
                        "t:urlDecodeUni",
                        "msg:'SQL injection'",
                        "tag:'paranoia-level/1'",
                        "setvar:'tx.inbound_anomaly_score_pl1=+%{tx.critical_anomaly_score}'",
                    ),
                ),
            ),
        ),
        930120: crs.Definition(
            930120,
            (
                crs.Link(
                    "ARGS",
                    "@pmFromFile lfi-os-files.data",
                    ("id:930120", "phase:1", "block", "tag:'paranoia-level/2'", "chain"),
                ),
                crs.Link(
                    "MATCHED_VARS",
                    "!@rx ^%{tx.kept}$",
                    ("t:none", "setvar:'tx.kept=1'", "setvar:'tx.lfi_score=+5'", "chain"),
                ),
                crs.Link("TX:kept", "@eq 1", ("t:none",)),
            ),
        ),
    }

    def counters(self, exceptions: str) -> list[str]:
        layer = generate(
            [load_proxy("shop", WAF_OBJECT.format(name="shop", waf=exceptions, web=8080).encode())],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
            rule_definitions=self.DEFINITIONS,
        )
        engine = layer.waf_files["coraza.yaml"]
        if "Allowed by exception" in engine:
            self.assertLess(engine.index("id:900000"), engine.index("Allowed by exception"))
            self.assertLess(
                engine.index("Include /etc/haproxy/waf/crs/rules/REQUEST-90[01]-*.conf"),
                engine.index("Allowed by exception"),
            )
            self.assertLess(
                engine.index("Allowed by exception"),
                engine.index("Include /etc/haproxy/waf/crs/rules/REQUEST-90[2-9]-*.conf"),
            )
        return [
            line.strip()
            for line in engine.splitlines()
            if "SecRule" in line
            and ("Allowed by exception" in line or line.startswith("        SecRule"))
        ]

    def test_the_rule_narrowed_to_the_field_and_its_paths(self) -> None:
        [first, second] = self.counters(
            "  exceptions:\n    - {rule: 942100, field: 'ARGS:q', paths: [/, /a.b(c)]}"
        )
        self.assertEqual(
            first,
            'SecRule REQUEST_FILENAME "@rx ^(?://?|/a[.]b[(]c[)])$" "id:342100,phase:2,pass,log,'
            "tag:'paranoia-level/1',"
            "msg:'Allowed by exception 942100',"
            "logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR_NAME}=%{MATCHED_VAR}',"
            't:none,t:urlDecodeUni,t:normalisePath,chain"',
        )
        self.assertEqual(second, 'SecRule ARGS:q "@detectSQLi" "capture,t:none,t:urlDecodeUni"')

    def test_one_slot_per_exception_on_a_rule_six_at_most(self) -> None:
        listed = "".join(f"    - {{rule: 942100, field: 'ARGS:a{n}'}}\n" for n in range(7))
        written = self.counters("  exceptions:\n" + listed + "    - {rule: 941100}")
        ids = [line.split('"id:', 1)[1].split(",", 1)[0] for line in written if '"id:' in line]
        self.assertEqual(ids, ["342100", "442100", "542100", "642100", "742100", "842100"])
        waf = load_proxy(
            "shop",
            WAF_OBJECT.format(name="shop", waf="  exceptions:\n" + listed, web=8080).encode(),
        ).waf
        assert waf is not None
        self.assertEqual(waf_counter_ids(waf.exceptions)[-1], None)
        self.assertEqual(waf_counter_rule(842100), 942100)

    def test_a_number_said_is_kept_and_the_others_take_the_first_free(self) -> None:
        """26-12-25: the counter was the place in the list, so removing one exception
        gave every later one on its rule another's counts, or none."""

        written = self.counters(
            "  exceptions:\n"
            "    - {rule: 942100, field: 'ARGS:new'}\n"
            "    - {rule: 942100, field: 'ARGS:b', counter: 2}\n"
            "    - {rule: 942100, field: 'ARGS:c', counter: 1}\n"
            "    - {rule: 942100, field: 'ARGS:d'}\n"
        )
        ids = [
            (line.split('"id:', 1)[1].split(",", 1)[0], line.split(" ")[1])
            for line in written
            if '"id:' in line
        ]
        self.assertEqual(
            ids,
            [
                ("542100", "ARGS:new"),
                ("442100", "ARGS:b"),
                ("342100", "ARGS:c"),
                ("642100", "ARGS:d"),
            ],
        )

    def test_a_number_outside_the_six_or_said_twice_is_refused(self) -> None:
        for listed, why in (
            ("    - {rule: 942100, counter: 7}\n", "counter must be 1 to 6"),
            ("    - {rule: 942100, counter: 0}\n", "counter must be 1 to 6"),
            ("    - {rule: 942100, counter: true}\n", "counter must be 1 to 6"),
            (
                "    - {rule: 942100, field: 'ARGS:a', counter: 2}\n"
                "    - {rule: 942100, field: 'ARGS:b', counter: 2}\n",
                "the same counter",
            ),
        ):
            with self.subTest(listed=listed), self.assertRaisesRegex(ModelError, why):
                self.counters("  exceptions:\n" + listed)
        self.counters(
            "  exceptions:\n    - {rule: 942100, counter: 2}\n    - {rule: 930120, counter: 2}\n"
        )

    def test_a_chain_its_list_file_its_level_and_what_a_later_link_reads(self) -> None:
        written = self.counters("  exceptions:\n    - {rule: 930120}")
        # The variable the rule sets for a later link is the counter's own (B601); the first link
        # says where it matched and the last keeps what it matched. The guards come last: a link
        # over `MATCHED_VARS` would read what they matched (B602).
        self.assertEqual(
            written,
            [
                'SecRule ARGS "@pmFromFile /etc/haproxy/waf/crs/rules/lfi-os-files.data" '
                "\"id:330120,phase:1,pass,log,tag:'paranoia-level/2',"
                "msg:'Allowed by exception 930120',"
                "logdata:'%{tx.hc330120_target}=%{tx.hc330120_target}=%{tx.hc330120_data}',"
                "setvar:'tx.hc330120_target=%{MATCHED_VAR_NAME}',chain\"",
                'SecRule MATCHED_VARS "!@rx ^%{tx.kept}$" "t:none,setvar:\'tx.hc330120_v0=1\',chain"',
                'SecRule TX:hc330120_v0 "@eq 1" "t:none,setvar:\'tx.hc330120_data=%{MATCHED_VAR}\',chain"',
                'SecRule TX:DETECTION_PARANOIA_LEVEL "@ge 2" "t:none"',
            ],
        )

    def test_no_counter_without_the_rule_s_text(self) -> None:
        self.assertEqual(self.counters("  exceptions:\n    - {rule: 941100}"), [])


@unittest.skipUnless(WAF_RULES.is_dir(), "the rule set is not installed here")
class TheCounterVariablesAreTheCounters(unittest.TestCase):
    """B601: what a counter sets and reads of its own, for every rule of the installed rule set."""

    definitions: Mapping[int, crs.Definition]

    @classmethod
    def setUpClass(cls) -> None:
        installed = crs.installed(WAF_RULES)
        assert installed is not None
        cls.definitions = crs.definitions(installed)

    @staticmethod
    def counter(rule: int, definition: crs.Definition, slot: int = 0) -> tuple[int, list[str]]:
        number = (3 + slot) * 100000 + rule % 100000
        return number, _waf_counter(WafException(rule=rule), number, definition)

    @staticmethod
    def own_setvars(definition: crs.Definition) -> set[str]:
        """What the rule itself sets (lower case, not a score), read straight from its text."""

        found: set[str] = set()
        for link in definition.links:
            for action in link.actions:
                named = re.match(r"setvar:'?tx\.([^=']+)=", action, re.IGNORECASE)
                if named and "score" not in named.group(1).lower():
                    found.add(named.group(1).lower())
        return found

    def test_the_rules_that_read_what_they_set_are_the_ones_measured(self) -> None:
        """CRS 4.25.2: 5 of 53 chained rules by plain name and 931130 and 920450 by a macro in it."""

        chained = {
            rule
            for rule, definition in self.definitions.items()
            if len(definition.links) > 1 and counter_variables(rule, definition.links)
        }
        self.assertTrue(
            {901320, 920420, 920440, 920450, 920480, 931130} <= chained, sorted(chained)
        )

    def test_a_counter_sets_under_its_own_names_and_its_later_links_read_only_those(self) -> None:
        for rule, definition in sorted(self.definitions.items()):
            number, lines = self.counter(rule, definition)
            own = self.own_setvars(definition)
            stems = {name.partition("%{")[0] for name in own}
            with self.subTest(rule=rule):
                for line in lines:
                    for name in re.findall(r"setvar:'tx\.([^=']+)=", line, re.IGNORECASE):
                        self.assertTrue(name.startswith(f"hc{number}_"), (name, line))
                for line in lines[1 : len(definition.links)]:
                    variables, operator = re.match(r'\s*SecRule (\S+) "(.*)" "', line).groups()  # type: ignore[union-attr]
                    for target in re.finditer(
                        r"TX:(?:/((?:\\.|[^/\\])*)/|([^|/][^|]*))", variables, re.IGNORECASE
                    ):
                        regex, plain = target.groups()
                        if plain is not None:
                            if (
                                not plain.startswith(f"hc{number}_")
                                and plain.upper() != "DETECTION_PARANOIA_LEVEL"
                            ):
                                self.assertNotIn(plain.lower(), own, line)
                        elif not regex.startswith(f"^hc{number}_"):
                            for stem in stems:
                                self.assertIsNone(re.search(regex, stem, re.IGNORECASE), line)
                    for macro in re.findall(r"%\{tx\.([^}]+)\}", operator, re.IGNORECASE):
                        if not macro.startswith(f"hc{number}_"):
                            self.assertNotIn(macro.lower(), own, line)

    def test_no_regex_target_of_the_rule_set_reads_a_counter_variable_of_an_ordinary_request(
        self,
    ) -> None:
        """A `TX:/…/` of the rule set against the counters' names, with no word of the request in them.

        What this proves: for a request whose parameter and header names hold
        no stem a regex target reads, no counter variable is read by one. It
        does not prove it for a name that does (B602, see the next test).
        """

        regexes = {
            target.group(1)
            for definition in self.definitions.values()
            for link in definition.links
            for target in re.finditer(r"TX:/((?:\\.|[^/\\])*)/", link.variables, re.IGNORECASE)
        }
        self.assertGreater(len(regexes), 5)
        for rule in self.definitions:
            for slot in range(WAF_COUNTER_SLOTS):
                number = (3 + slot) * 100000 + rule % 100000
                names = [f"hc{number}_target", f"hc{number}_data"] + [
                    f"hc{number}_v{n}{tail}" for n in range(4) for tail in ("", "_x")
                ]
                for regex in regexes:
                    pattern = re.compile(regex, re.IGNORECASE)
                    for name in names:
                        self.assertIsNone(pattern.search(name), (regex, name))

    def test_a_name_in_the_request_that_holds_a_stem_the_rule_set_reads_is_read_as_one_of_its_own(
        self,
    ) -> None:
        """The corner (B602): a counter's variable keeps the request's name, and three regexes read a stem.

        922110 reads `MULTIPART_HEADERS_CONTENT_TYPES_*`, 921180
        `paramcounter_.*` and 931130 `rfi_parameter_.*`, none anchored. A
        parameter or header named with one makes the counter's variable one of
        theirs, so a request that holds such a name can be refused by another
        rule while an exception for 931130 or 920450 is in force; only in the
        refusing direction, and with names no client uses. If this list
        changes, the corner has changed: read the manual's *What it does not
        do* and `counter_variables` again.
        """

        readers: dict[str, set[int]] = {}
        for rule, definition in self.definitions.items():
            for link in definition.links:
                for target in re.finditer(r"TX:/((?:\\.|[^/\\])*)/", link.variables, re.IGNORECASE):
                    for stem in (
                        "multipart_headers_content_types",
                        "paramcounter_",
                        "rfi_parameter_",
                    ):
                        for name in (f"hc331130_v0_args:{stem}x", f"hc320450_v0_{stem}x"):
                            if re.search(target.group(1), name, re.IGNORECASE):
                                readers.setdefault(stem, set()).add(rule)
        self.assertEqual(
            readers,
            {
                "multipart_headers_content_types": {922110},
                "paramcounter_": {921180},
                "rfi_parameter_": {931130},
            },
        )
        # No name of a counter, built without a name from the request, is read by any.
        self.assertEqual(
            counter_variables(331130, self.definitions[931130].links)[
                "rfi_parameter_%{matched_var_name}"
            ][0],
            "hc331130_v0_%{MATCHED_VAR_NAME}",
        )

    def test_a_chained_rule_s_counter_keeps_where_it_matched_and_names_it(self) -> None:
        for rule, definition in sorted(self.definitions.items()):
            if len(definition.links) > 1:
                number, lines = self.counter(rule, definition)
                with self.subTest(rule=rule):
                    text = "\n".join(lines)
                    self.assertIn(f"setvar:'tx.hc{number}_target=%{{MATCHED_VAR_NAME}}'", text)
                    self.assertIn(f"setvar:'tx.hc{number}_data=%{{MATCHED_VAR}}'", text)
                    self.assertIn(
                        f"logdata:'%{{tx.hc{number}_target}}=%{{tx.hc{number}_target}}="
                        f"%{{tx.hc{number}_data}}'",
                        lines[0],
                    )
                    #
                    # The guards come after the rule's links, and the first
                    # line is the rule's first link.
                    #
                    self.assertFalse(lines[0].startswith("SecRule REQUEST_FILENAME "), lines[0])
                    self.assertFalse(lines[0].startswith("SecRule TX:DETECTION_PARANOIA"), lines[0])

    def test_the_member_a_chain_names_is_the_last_link_s_where_it_holds_the_member(self) -> None:
        """B602: which chains log the last link's name and which the first link's."""

        by_last = set()
        for rule, definition in self.definitions.items():
            if len(definition.links) > 1:
                number, lines = self.counter(rule, definition)
                if f"setvar:'tx.hc{number}_target=%{{MATCHED_VAR_NAME}}'" in "\n".join(lines[1:]):
                    by_last.add(rule)
        # Over `MATCHED_VARS`/`MATCHED_VAR`, or a variable the rule named after the member.
        self.assertEqual(
            by_last,
            {920450, 920451, 922100, 931130, 932180, 932200, 932206, 932207, 932240, 933150}
            | {941310, 942200, 942440, 944110, 944120},
        )
        for rule in (942130, 942131, 942521, 943110, 920420, 920440, 920480):
            number, lines = self.counter(rule, self.definitions[rule])
            with self.subTest(rule=rule):
                self.assertIn(f"setvar:'tx.hc{number}_target=%{{MATCHED_VAR_NAME}}'", lines[0])

    def test_every_counter_carries_the_tag_of_its_rule(self) -> None:
        for rule, definition in sorted(self.definitions.items()):
            number, lines = self.counter(rule, definition)
            with self.subTest(rule=rule):
                self.assertIn(f"tag:'paranoia-level/{definition.paranoia}'", lines[0])


@unittest.skipUnless(WAF_RULES.is_dir(), "the rule set is not installed here")
class ARuleThatNamesNoFieldIsGivenLogTextThatDoes(unittest.TestCase):
    """B601: a rule over a whole collection logs `NAME=value`, so the page can offer the field."""

    definitions: Mapping[int, crs.Definition]

    @classmethod
    def setUpClass(cls) -> None:
        installed = crs.installed(WAF_RULES)
        assert installed is not None
        cls.definitions = crs.definitions(installed)

    def test_the_rules_are_those_the_installed_rule_set_defines_without_a_name(self) -> None:
        """CRS 4.25.2 and 4.25.3: each over a collection an exception can name, whose text does not name a member.

        931130, 932200 and 932240 name it through a variable the first link
        set, which is the first link's last match and not the one the later
        links accepted (B602). 920120 and 920121 read an upload's names, which
        an exception can name by the form field.
        """

        listed = waf_unnamed_rules(self.definitions)
        self.assertEqual(
            listed,
            (920120, 920121, 920230, 921170, 931130) + (932200, 932240, 944150, 944151, 944152),
        )
        for rule in (920450, 920451, 922120, 922130, 922150, 931130, 942440, 920272, 942100):
            with self.subTest(rule=rule):
                self.assertEqual(rule in listed, rule == 931130)

    def test_every_rule_on_the_list_names_a_collection_an_exception_can_name(self) -> None:
        """B602: a rule is given the text only if a field of the log text can be an exception's."""

        for rule in waf_unnamed_rules(self.definitions):
            links = self.definitions[rule].links
            with self.subTest(rule=rule):
                targets = [
                    (found.group(1).upper(), found.group(2))
                    for found in re.finditer(
                        r"(?<![A-Za-z0-9_:/!&])([A-Za-z_]+)(:[^|]*)?", links[0].variables
                    )
                ]
                self.assertTrue(
                    any(key is None and name in WAF_KEYED_FIELDS for name, key in targets),
                    targets,
                )
                if len(links) > 1:
                    last = links[-1].variables.upper()
                    self.assertTrue(
                        any(name in last for name in (*WAF_KEYED_FIELDS, "MATCHED_VAR", "TX:/")),
                        last,
                    )

    def test_no_text_the_generator_gives_an_engine_directive_holds_a_blank(self) -> None:
        """B602: `SecRuleUpdateActionById` splits its argument at blanks, and an engine given one does not start.

        A `:` goes through (measured 26-12-18); a blank in the text of an action
        stopped the engine on every node.
        """

        self.assertEqual(
            WAF_NAMED_LOGDATA, "logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
        )
        layer = generate(
            [
                load_proxy(
                    "shop",
                    WAF_OBJECT.format(name="shop", waf="  mode: block", web=8080).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
            rule_definitions=self.definitions,
        )
        updates = [
            line.strip()
            for line in layer.waf_files["coraza.yaml"].splitlines()
            if line.strip().startswith("SecRuleUpdateActionById")
        ]
        self.assertEqual(len(updates), len(waf_unnamed_rules(self.definitions)))
        for line in updates:
            [directive, rule, action] = line.split(" ")
            self.assertEqual(
                (directive, action),
                ("SecRuleUpdateActionById", f'"{WAF_NAMED_LOGDATA}"'),
            )
            self.assertRegex(rule, r"^9[0-9]{5}$")
            self.assertEqual(len(line.split()), 3, line)

    def test_the_directive_follows_every_rule_include_and_the_plugin_and_precedes_the_exceptions(
        self,
    ) -> None:
        layer = generate(
            [
                load_proxy(
                    "shop",
                    WAF_OBJECT.format(
                        name="shop",
                        waf="  mode: block\n  exceptions:\n    - {rule: 920350}",
                        web=8080,
                    ).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
            rule_definitions=self.definitions,
        )
        text = layer.waf_files["coraza.yaml"]
        lines = [line.strip() for line in text.splitlines()]
        updates = [line for line in lines if line.startswith("SecRuleUpdateActionById")]
        self.assertEqual(
            updates,
            [
                f'SecRuleUpdateActionById {rule} "{WAF_NAMED_LOGDATA}"'
                for rule in waf_unnamed_rules(self.definitions)
            ],
        )
        last_include = max(
            i
            for i, line in enumerate(lines)
            if line.startswith("Include ") and "rules/RESPONSE" in line
        )
        first = lines.index(updates[0])
        self.assertGreater(first, last_include)
        self.assertLess(lines.index(updates[-1]), lines.index("SecRuleRemoveById 920350"))

    def test_an_object_without_the_rule_set_gets_none(self) -> None:
        layer = generate(
            [
                load_proxy(
                    "shop", WAF_OBJECT.format(name="shop", waf="  mode: block", web=8080).encode()
                )
            ],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
        )
        self.assertNotIn("SecRuleUpdateActionById", layer.waf_files["coraza.yaml"])


class TwoObjectsMayNotShareAName(unittest.TestCase):
    """Review 2026-10-03, K2: one pass over the names, the same refusal as before."""

    def shop(self, name: str) -> Any:
        document = OBJECT.format(
            hostname=f"{name}.example.com", web=8080, api=8081, orders=8082, site2=8083
        )
        return load_apart(name, document.encode().replace(b"name: shop", f"name: {name}".encode()))

    def layer(self, *names: str) -> GeneratedLayer:
        return generate(
            [self.shop(name) for name in names],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
        )

    def test_the_names_that_repeat_are_listed_once_in_order(self) -> None:
        with self.assertRaises(GeneratorError) as raised:
            self.layer("shop", "web", "shop", "api", "web", "web")
        self.assertEqual(str(raised.exception), "two objects share a name: shop, web")

    def test_no_objects_and_unique_names_are_accepted(self) -> None:
        self.assertIsInstance(self.layer(), GeneratedLayer)
        self.assertIsInstance(self.layer("shop", "web"), GeneratedLayer)


class TheWafLayerIsWrittenOnlyWhereItIsUsed(unittest.TestCase):
    """What the generator writes for the engine, without running it (B230, B232)."""

    def layer(self, waf: str | None, **options: object) -> GeneratedLayer:
        text = WAF_OBJECT.format(name="shop", waf=waf or "", web=8080)
        if waf is None:
            text = text.replace("waf:\n\n", "")
        return generate(
            [load_proxy("shop", text.encode())],
            vips={"main": Vip(name="main", address="192.0.2.1")},
            default_vip="main",
            **options,  # type: ignore[arg-type]
        )

    def test_a_cluster_without_the_engine_gets_no_trace_of_it(self) -> None:
        layer = self.layer(None)
        self.assertEqual(layer.waf_files, {})
        self.assertNotIn("1000-waf.cfg", layer.configuration)
        self.assertNotIn("spoe", layer.configuration["1000-frontends.cfg"])

    def test_an_object_with_the_engine_off_is_generated_as_one_without_it(self) -> None:
        """`mode: off` keeps the settings and exceptions in the object (26-10-03);
        the release carries no trace of the engine, so a node needs none."""

        layer = self.layer("  mode: off\n  paranoia: 2\n  exceptions: [{rule: 920350}]")
        self.assertEqual(layer.waf_files, {})
        self.assertNotIn("1000-waf.cfg", layer.configuration)
        self.assertNotIn("spoe", layer.configuration["1000-frontends.cfg"])
        self.assertNotIn("coraza", layer.configuration["1000-frontends.cfg"])

    def test_a_body_is_read_as_what_a_lenient_application_takes_it_for(self) -> None:
        """Coraza 3.9's recommendations: a mark ahead of the type, or an odd one before `+json`."""

        parsers = [
            (found[1], found[2])
            for line in WAF_BASE
            if (
                found := re.fullmatch(
                    r'SecRule REQUEST_HEADERS:Content-Type "(.+?)" '
                    r'".*ctl:requestBodyProcessor=(\w+)"',
                    line,
                )
            )
        ]
        for content_type, parser in (
            ("application/json", "JSON"),
            (";application/json; charset=utf-8", "JSON"),
            ("application/problem+json", "JSON"),
            ("application/x_y!z+json", "JSON"),
            ('"application/x+json', "JSON"),
            ("text/xml", "XML"),
            (" ;text/xml", "XML"),
            ("application/soap+xml; charset=utf-8", "XML"),
            ("application/x-www-form-urlencoded", None),
            ("multipart/form-data; boundary=application/json", None),
            ("text/plain; a=application/x+json", None),
        ):
            with self.subTest(content_type):
                chosen = [name for pattern, name in parsers if re.search(pattern, content_type)]
                self.assertEqual(chosen[-1:], [parser] if parser else [])

    @unittest.skipUnless(WAF_RULES.is_dir(), "the rule set is not installed here")
    def test_the_globs_take_every_rule_file_once_in_order(self) -> None:
        """Split around the counters, the includes still read `*.conf`, in its order."""

        names = sorted(path.name for path in (WAF_RULES / "rules").glob("*.conf"))
        taken = [
            name
            for pattern in (*WAF_RULES_BEFORE_COUNTERS, *WAF_RULES_AFTER_COUNTERS)
            for name in names
            if fnmatch.fnmatchcase(name, pattern)
        ]
        self.assertEqual(taken, names)
        self.assertEqual(
            [n for n in names if fnmatch.fnmatchcase(n, WAF_RULES_BEFORE_COUNTERS[0])],
            ["REQUEST-901-INITIALIZATION.conf"],
        )

    PLUGIN = crs.Plugin(
        ahead=(
            "plugins/nextcloud-rule-exclusions-config.conf",
            "plugins/nextcloud-rule-exclusions-before.conf",
        ),
        after=("plugins/nextcloud-rule-exclusions-after.conf",),
    )

    def engine_directives(self, layer: GeneratedLayer) -> list[str]:
        """The one object's directives in `coraza.yaml`, in order."""

        lines = layer.waf_files["coraza.yaml"].splitlines()
        start = lines.index("  - name: shop") + 2
        end = next(i for i, line in enumerate(lines) if line.startswith("    response_check"))
        return [line.strip() for line in lines[start:end]]

    def test_an_application_runs_its_plugin_around_the_rule_set_and_reads_other_bodies_whole(
        self,
    ) -> None:
        """B569, B573: setup, then the raw body choice and the plugin, then the rules, then its after-rules."""

        layer = self.layer(
            "  mode: block\n  application: nextcloud\n  exceptions: [{rule: 942100}]",
            waf_plugins={"nextcloud": self.PLUGIN},
        )
        directives = self.engine_directives(layer)
        crs_dir = "/etc/haproxy/waf/crs"

        def at(text: str) -> int:
            return next(i for i, line in enumerate(directives) if text in line)

        raw = at("ctl:requestBodyProcessor=RAW")
        self.assertLess(at("ctl:requestBodyProcessor=JSON"), raw)
        self.assertLess(at(f"Include {crs_dir}/crs-setup.conf"), raw)
        self.assertLess(at("id:900510"), raw)
        self.assertEqual(
            directives[raw + 1 : raw + 3],
            [
                f"Include {crs_dir}/plugins/nextcloud-rule-exclusions-config.conf",
                f"Include {crs_dir}/plugins/nextcloud-rule-exclusions-before.conf",
            ],
        )
        self.assertEqual(directives[raw + 3], f"Include {crs_dir}/rules/REQUEST-90[01]-*.conf")
        after = at("nextcloud-rule-exclusions-after.conf")
        self.assertLess(at("RESPONSE-*.conf"), after)
        self.assertIn("id:200010,", directives[raw])

    def test_an_object_without_an_application_reads_bodies_as_before(self) -> None:
        """B573: the raw body and the plugin are the chosen object's alone; today's objects are unchanged."""

        plain = self.layer("  mode: block", waf_plugins={"nextcloud": self.PLUGIN})
        text = plain.waf_files["coraza.yaml"]
        self.assertNotIn("requestBodyProcessor=RAW", text)
        self.assertNotIn("plugins/", text)
        self.assertEqual(text, self.layer("  mode: block").waf_files["coraza.yaml"])

    def test_an_application_the_rule_set_does_not_carry_is_refused_by_name(self) -> None:
        for plugins in ({}, {"wordpress": self.PLUGIN}):
            with (
                self.subTest(plugins=list(plugins)),
                self.assertRaisesRegex(
                    GeneratorError,
                    "shop: the rule set on the manager has no exceptions for Nextcloud",
                ),
            ):
                self.layer("  mode: log\n  application: nextcloud", waf_plugins=plugins)

    def test_an_application_on_an_object_with_the_engine_off_writes_nothing(self) -> None:
        layer = self.layer("  mode: off\n  application: nextcloud", waf_plugins={})
        self.assertEqual(layer.waf_files, {})

    def engine_error_lines(self, on_engine_error: str) -> list[str]:
        frontend = self.layer(f"  mode: block\n  on_engine_error: {on_engine_error}")
        return [
            line.strip()
            for line in frontend.configuration["1000-frontends.cfg"].splitlines()
            if "txn.coraza.error" in line
            and "set-var(txn.rule)" in line
            or ("txn.coraza.error" in line and ("deny_status 503" in line or "reject" in line))
        ]

    def test_a_client_that_left_is_named_after_the_general_engine_failure(self) -> None:
        """26-11-01: SPOE error 4 is the client leaving, not the engine failing."""

        lines = self.engine_error_lines("deny")
        left = "{ var(txn.coraza.error),lower,add(0) -m int 4 }"
        self.assertEqual(
            [line.split(" if ")[0] for line in lines],
            [
                "http-request set-var(txn.rule) str(waf-engine:deny)",
                "http-request set-var(txn.rule) str(waf-engine/interrupted:deny)",
                "http-request reject",
                "http-request deny deny_status 503",
            ],
        )
        self.assertIn(left, lines[1])
        self.assertIn(left, lines[2])
        self.assertIn("{ var(txn.coraza.error) -m found }", lines[0])
        self.assertIn("{ var(txn.coraza.error) -m found }", lines[3])

    def test_a_blocking_object_that_allows_still_refuses_the_client_that_left(self) -> None:
        """26-11-01: `allow` is for the engine failing; a half-closing client bypassed the WAF."""

        lines = self.engine_error_lines("allow")
        self.assertEqual(
            [line.split(" if ")[0] for line in lines],
            [
                "http-request set-var(txn.rule) str(waf-engine/interrupted:deny)",
                "http-request reject",
                "http-request set-var(txn.rule) str(waf-engine:log)",
            ],
        )
        self.assertIn("-m int 4", lines[0])
        self.assertIn("-m int 4", lines[1])
        self.assertNotIn("-m int 4", lines[2])

    def test_a_logged_engine_failure_names_the_client_leaving_first(self) -> None:
        """A log-only object refuses nothing, so the client that left is only named."""

        frontend = self.layer("  mode: log\n  on_engine_error: allow")
        lines = [
            line.strip()
            for line in frontend.configuration["1000-frontends.cfg"].splitlines()
            if "txn.coraza.error" in line and "set-var(txn.rule)" in line
        ]
        self.assertEqual(
            [line.split(" if ")[0] for line in lines],
            [
                "http-request set-var(txn.rule) str(waf-engine/interrupted:log)",
                "http-request set-var(txn.rule) str(waf-engine:log)",
            ],
        )
        self.assertIn("-m int 4", lines[0])
        self.assertNotIn("reject", frontend.configuration["1000-frontends.cfg"])

    def test_the_default_blocking_object_refuses_the_client_that_left(self) -> None:
        """`mode: block` with the default `on_engine_error: deny` refuses on an engine error, so it rejects."""

        lines = self.engine_error_lines("deny")
        default = self.layer("  mode: block")
        written = [
            line.strip().split(" if ")[0]
            for line in default.configuration["1000-frontends.cfg"].splitlines()
            if "txn.coraza.error" in line
            and ("set-var(txn.rule)" in line or "reject" in line or "deny_status 503" in line)
        ]
        self.assertEqual(written, [line.split(" if ")[0] for line in lines])
        self.assertIn("http-request reject", written)

    def test_an_object_that_only_logs_writes_no_refusal_whatever_it_says(self) -> None:
        """A4 (B587): `on_engine_error` is a blocking object's choice."""

        for said in ("  mode: log", "  mode: log\n  on_engine_error: deny"):
            with self.subTest(said):
                written = self.layer(said).configuration["1000-frontends.cfg"]
                self.assertNotIn("waf-engine:deny", written)
                self.assertNotIn("deny_status 503 if", written.split("txn.coraza.error", 1)[-1])
                self.assertNotIn("http-request reject", written)

    def test_each_object_is_an_application_and_an_unknown_name_inspects_nothing(self) -> None:
        layer = self.layer("  paranoia: 3\n  exceptions: [{rule: 920350}]")
        engine = layer.waf_files["coraza.yaml"]
        self.assertIn("default_application: _unknown", engine)
        self.assertIn("  - name: shop\n", engine)
        self.assertIn("setvar:tx.blocking_paranoia_level=3", engine)
        self.assertLess(
            engine.index("Include /etc/haproxy/waf/crs/rules/RESPONSE-*.conf"),
            engine.index("SecRuleRemoveById 920350"),
        )
        self.assertIn("  - name: _unknown\n    directives: |\n      SecRuleEngine Off", engine)
        self.assertIn("bind: 127.0.0.1:9520", engine)
        self.assertIn(
            "filter spoe engine coraza config /etc/haproxy/waf/spoe.conf",
            layer.configuration["1000-frontends.cfg"],
        )

    def test_a_star_segment_is_any_one_segment_and_a_star_in_a_name_is_itself(self) -> None:
        """26-12-08: Immich's thumbnails carry an ID each; an exact list covered the pictures seen."""

        engine = self.layer(
            "  exceptions:\n"
            "    - {rule: 942100, field: ARGS:c, paths: ['/api/assets/*/thumbnail', '/a*b']}"
        ).waf_files["coraza.yaml"]
        self.assertIn(
            'SecRule REQUEST_FILENAME "@rx ^/api/assets/[^/]+/thumbnail$" "id:210001,phase:1,'
            'pass,nolog,t:none,t:urlDecodeUni,t:normalisePath,ctl:ruleRemoveTargetById=942100;ARGS:c"',
            engine,
        )
        self.assertIn('SecRule REQUEST_FILENAME "@streq /a*b" "id:210000,', engine)
        # The exception's counter narrows to the same paths.
        from haprion import generate as generator

        self.assertEqual(
            [generator._waf_path_pattern(p) for p in ("/a*b", "/api/assets/*/thumbnail", "/")],
            ["/a[*]b", "/api/assets/[^/]+/thumbnail", "//?"],
        )

    def test_exceptions_on_paths_come_before_the_rule_set_and_on_every_path_after(self) -> None:
        engine = self.layer(
            "  exceptions:\n"
            "    - {rule: 942100, field: ARGS:q, paths: [/search, /find]}\n"
            "    - {rule: 941100, paths: [/contact]}\n"
            "    - {rule: 941100, field: ARGS:q, paths: [/]}\n"
            "    - {rule: 942100, field: 'REQUEST_HEADERS:User-Agent'}\n"
            "    - {rule: 913100}"
        ).waf_files["coraza.yaml"]
        rule_set = engine.index("Include /etc/haproxy/waf/crs/crs-setup.conf")
        for line in (
            'SecRule REQUEST_FILENAME "@streq /find" "id:210000,phase:1,pass,nolog,'
            't:none,t:urlDecodeUni,t:normalisePath,ctl:ruleRemoveTargetById=942100;ARGS:q"',
            'SecRule REQUEST_FILENAME "@streq /search" "id:210001,phase:1,pass,nolog,'
            't:none,t:urlDecodeUni,t:normalisePath,ctl:ruleRemoveTargetById=942100;ARGS:q"',
            'SecRule REQUEST_FILENAME "@streq /contact" "id:210002,phase:1,pass,nolog,'
            't:none,t:urlDecodeUni,t:normalisePath,ctl:ruleRemoveById=941100"',
            'SecRule REQUEST_FILENAME "@rx ^//?$" "id:210003,phase:1,pass,nolog,'
            't:none,t:urlDecodeUni,t:normalisePath,ctl:ruleRemoveTargetById=941100;ARGS:q"',
        ):
            self.assertLess(engine.index(line), rule_set)
        for line in (
            'SecRuleUpdateTargetById 942100 "!REQUEST_HEADERS:User-Agent"',
            "SecRuleRemoveById 913100",
        ):
            self.assertGreater(engine.index(line), rule_set)

    def test_nothing_else_may_take_the_engine_s_port(self) -> None:
        with self.assertRaisesRegex(Exception, "WAF engine"):
            self.layer(
                "  mode: log",
                settings=ClusterSettings(metrics=Metrics(9520, ("192.0.2.0/24",))),
                node_addresses=(("node-a", "192.0.2.11"),),
            )


HEARD_CHECK = """
schema: 1
name: heard
hostnames: [heard.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
backends:
  web:
    balance: roundrobin
    health:
      type: http
      path: /healthz
{host}    servers:
      - host: 127.0.0.1
        port: {web}
"""


def recording_server(port: int) -> tuple[socket.socket, list[bytes]]:
    """A server that keeps the first bytes of every connection and answers 200."""

    heard: list[bytes] = []
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                connection.settimeout(2)
                data = b""
                with contextlib.suppress(OSError):
                    while b"\r\n\r\n" not in data:
                        chunk = connection.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                if data:
                    heard.append(data)
                with contextlib.suppress(OSError):
                    connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n")

    threading.Thread(target=serve, daemon=True).start()
    return listener, heard


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class TheProbeAsksWhatTheCheckAsks(unittest.TestCase):
    """*Test health check* sends the bytes HAProxy's check sends (26-11-03).

    It sent HTTP/1.1 with the server's name as Host where HAProxy sends HTTP/1.0
    and no header at all, so a backend answering 400 to a request without a
    Host was reported up by the test and down by the nodes. Held against a
    running HAProxy rather than against the words in the file, because what
    HAProxy puts on the wire for `http-check send` is the thing in question.
    """

    @spawned.retry_on_taken_port
    def heard(self, host: str | None) -> tuple[bytes, bytes]:
        from tests.test_health_probe import ask

        web = free_port()
        listener, heard = recording_server(web)
        self.addCleanup(listener.close)
        port = free_port()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        layer = generate(
            [
                load_proxy(
                    "heard",
                    HEARD_CHECK.format(
                        web=web, host=f"      host: {host}\n" if host else ""
                    ).encode(),
                )
            ],
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            ports={"http": port},
        )
        arguments = write_release(Path(directory.name), layer)
        binary = shutil.which("haproxy")
        assert binary is not None
        process = start_haproxy(binary, arguments, port)
        try:
            deadline = time.monotonic() + 10
            while not heard and time.monotonic() < deadline:
                time.sleep(0.1)
        finally:
            process.terminate()
            process.wait(timeout=5)
        self.assertTrue(heard, "HAProxy sent no check")
        checked = heard[0]

        heard.clear()
        code, _ = ask(
            {
                "schema_version": 1,
                "targets": [
                    {
                        "type": "http",
                        "host": "127.0.0.1",
                        "port": web,
                        "path": "/healthz",
                        "host_header": host or "",
                    }
                ],
            }
        )
        self.assertEqual(code, 0)
        self.assertTrue(heard, "the probe sent nothing")
        return checked, heard[0]

    def test_without_a_host_header_both_send_none(self) -> None:
        checked, probed = self.heard(None)

        self.assertEqual(probed, checked)
        self.assertNotIn(b"host:", probed.lower())

    def test_with_a_host_header_both_send_it(self) -> None:
        checked, probed = self.heard("app.example.com")

        self.assertEqual(probed, checked)
        self.assertIn(b"host: app.example.com", probed.lower())


def new_cluster_core(root: Path) -> str:
    """The core a new cluster is given, with its counters file under `root`.

    The template itself, not a copy: a copy without the template's `defaults`
    passed while every new cluster without the traffic log warned (26-11-07).
    """

    core = cluster_definition.CORE_TEMPLATE.format(tls=tls_policy.core_defaults_lines())
    assert "/run/haproxy/stats.shm" in core
    return core.replace("/run/haproxy/stats.shm", str(root / "stats.shm"))


# Every access rule that refuses on the path or the query of a request. The body
# paths of the WAF are in the golden case `virtual-patching`.
SPELLED = """schema: 1
name: spelled
hostnames: [spelled.example.com]
listen:
  protocol: http
routes:
  - path: /
    backend: web
max_path_length: 9000
max_query_length: 9000
path_limits:
  - path: /login
    max_requests: 100
    window: 1m
deny_paths:
  mode: deny
  paths: [/listed]
  lists: [fragments]
deny_rules:
  - name: prefixed
    mode: deny
    path: /admin
  - name: within
    mode: deny
    match: contains
    path: /secret/
  - name: asked
    mode: deny
    query: {{contains: token}}
backends:
  web:
    balance: roundrobin
    health:
      type: disabled
    servers:
      - host: 127.0.0.1
        port: {web}
"""


@unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
class AReleaseLoadsWithoutWarnings(unittest.TestCase):
    """What a node's `haproxy -c` prints for a new cluster's core and several objects.

    Two warnings were printed on every deploy: a log format on the metrics
    frontend, which has no log address, and an `http-request` rule written
    after another object's `use_backend`. Both are about how the file reads,
    not what it does, and both are only visible in HAProxy's own output. A
    third on every frontend of a cluster without the traffic log: the
    template's `defaults` named a log format and nothing gave it an address.

    And HAProxy 3.5's notice for each refusal that reads the path or the query
    itself (26-12-25), ten on every deploy of a cluster with a few path rules.
    3.4 has no such notice, so there the objects prove only that they load.
    """

    def test_the_check_prints_nothing(self) -> None:
        for traffic_logging in (True, False):
            with self.subTest(traffic_logging=traffic_logging):
                self.assertEqual(self.warnings(traffic_logging=traffic_logging), [])

    def warnings(self, *, traffic_logging: bool) -> list[str]:
        web = 8080
        objects = [
            load_apart("guarded", GUARDED.format(web=web).encode()),
            load_apart("office", OFFICE_ONLY.format(web=web).encode()),
            *(
                load_apart(name, GUARDED.format(web=web).replace("guarded", name).encode())
                for name in ("second", "third")
            ),
            load_apart("spelled", SPELLED.format(web=web).encode()),
        ]
        layer = generate(
            objects,
            path_lists={"fragments": path_list("fragments", ["/.git/"], match="contains").patterns},
            vips={"main": Vip(name="main", address="127.0.0.1")},
            default_vip="main",
            networks={"office": ("198.51.100.0/24",)},
            trusted_proxies=("127.0.0.1",),
            settings=ClusterSettings(metrics=Metrics(9520, ("192.0.2.0/24",))),
            node_addresses=(("node-a", "127.0.0.1"),),
            countries=geo.Countries(
                stamp="2026-10-01",
                networks={"SE": ("198.51.100.0/25",), "XX": ("203.0.113.0/24",)},
            ),
            traffic_logging=traffic_logging,
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            arguments = write_release(root, layer)
            (root / "haproxy.cfg").write_text(new_cluster_core(root))
            binary = shutil.which("haproxy")
            assert binary is not None
            done = subprocess.run(
                [binary, "-c", *arguments], capture_output=True, text=True, timeout=30
            )
        self.assertEqual(done.returncode, 0, done.stderr)
        return [
            line
            for line in done.stderr.splitlines()
            if "WARNING" in line or "may be bypassed" in line
        ]
