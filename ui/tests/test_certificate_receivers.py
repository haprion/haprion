"""The receivers page (B142): the rows, the commands each host runs, the two jobs.

The engine's registration is tested with the engine. This side owns the
reading of the registry block, the derivation of the fetch commands from a
row, the form's refusals said before a job is queued, and the routes' gates.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion.cert_receiver import crypt

from haprion_ui import auth, certificate_receivers, db, jobs
from tests.test_api_contract import secrets_in_page
from tests.test_busy_clusters import held_job, workerless_job
from tests.test_certificate_delete import DeleteRouteTestCase
from tests.test_certificates import reading as certificate_reading
from tests.test_certificates import registered
from tests.test_login import configuration
from tests.test_queue_route import queued

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB5s root@lb-02.example.net"


def record(
    identifier: str = "lb-01",
    *,
    transport: str = "rsync",
    layout: str = "per-certificate",
    owner: str | None = None,
    allow: tuple[str, ...] = (),
    certificates: tuple[str, ...] = (),
) -> dict[str, object]:
    return {
        "id": identifier,
        "transport": transport,
        "layout": layout,
        "owner": owner or f"crx-{identifier.replace('.', '-')}",
        "path": f"/srv/certdist/receivers/{identifier}",
        "allow": list(allow),
        "certificates": list(certificates),
    }


def block(*records: dict[str, object], manager: str | None = "mgr.example.net") -> dict[str, Any]:
    return {
        "certificates": [
            registered(
                "app.example.com",
                kind="import",
                clusters=(),
                receivers=({"id": "lb-01", "format": "pkcs12"}, {"id": "lb-02.example.net"}),
            )
        ],
        "receivers": [str(item["id"]) for item in records],
        "manager": manager,
        "receiver_records": list(records),
    }


class ReadingTheRows(unittest.TestCase):
    def test_rows_carry_the_format_from_the_certificate_s_side(self) -> None:
        manager, rows = certificate_receivers.parse_receiver_rows(
            block(
                record("lb-01", transport="sftp", certificates=("app.example.com",)),
                record("lb-02.example.net", certificates=("app.example.com",)),
                record("192.0.2.9", transport="https", allow=("192.0.2.9/32",)),
            )
        )

        self.assertEqual(manager, "mgr.example.net")
        self.assertEqual(
            [row.identifier for row in rows], ["lb-01", "lb-02.example.net", "192.0.2.9"]
        )
        self.assertEqual(rows[0].holds[0].format, "pkcs12")
        self.assertEqual(rows[1].holds[0].format, "pem")
        self.assertEqual(rows[2].allow, ("192.0.2.9/32",))
        self.assertFalse(rows[0].removable)
        self.assertTrue(rows[2].removable)

    def test_a_block_from_an_older_helper_has_no_rows_and_no_manager(self) -> None:
        manager, rows = certificate_receivers.parse_receiver_rows(
            {"certificates": [], "receivers": ["lb-01"]}
        )
        self.assertIsNone(manager)
        self.assertEqual(rows, ())


class WhatTheHostRuns(unittest.TestCase):
    def rows(self, *records: dict[str, object]) -> tuple[Any, ...]:
        return certificate_receivers.parse_receiver_rows(block(*records))[1]

    def test_rsync_names_the_account_the_manager_and_each_certificate(self) -> None:
        (row,) = self.rows(record("lb-02.example.net", certificates=("app.example.com",)))
        steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
        commands = [step.command for step in steps]
        self.assertEqual(len(commands), 1)
        self.assertIn("crx-lb-02-example-net@mgr.example.net:app.example.com/", commands[0])
        self.assertIn("-o IdentitiesOnly=yes", commands[0])

    def test_rsync_keeps_no_owner_and_installs_as_root_after_checking_the_pair(self) -> None:
        (row,) = self.rows(record("lb-02.example.net", certificates=("app.example.com",)))
        (step,) = certificate_receivers.fetch_steps(row, "mgr.example.net")
        command = step.command
        self.assertNotIn("rsync -a", command)
        self.assertIn("--no-owner --no-group --chmod=D700,F600", command)
        self.assertIn("mktemp -d", command)
        self.assertIn("openssl pkey", command)
        self.assertIn("install -o root -g root -m 600", command)
        self.assertLess(command.index("openssl pkey"), command.index("install -o root"))

    def run_rsync_line(self, fake_rsync: str) -> tuple[int, list[str]]:
        (row,) = self.rows(record("lb-02.example.net", certificates=("app.example.com",)))
        (step,) = certificate_receivers.fetch_steps(row, "mgr.example.net")
        with tempfile.TemporaryDirectory() as work:
            bin_dir = Path(work, "bin")
            scratch = Path(work, "tmp")
            bin_dir.mkdir()
            scratch.mkdir()
            tool = bin_dir / "rsync"
            tool.write_text("#!/bin/sh\n" + fake_rsync + "\n")
            tool.chmod(0o755)
            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "TMPDIR": str(scratch)}
            done = subprocess.run(  # noqa: S603 - a fixed shell, the line under test
                ["/bin/sh", "-c", step.command], env=env, capture_output=True, check=False
            )
            return done.returncode, sorted(path.name for path in scratch.iterdir())

    def test_rsync_line_answers_with_the_failure_of_the_fetch_and_leaves_no_directory(self) -> None:
        code, left = self.run_rsync_line("exit 23")
        self.assertEqual(code, 23)
        self.assertEqual(left, [])

    def test_every_pair_check_fails_when_openssl_fails(self) -> None:
        lines = {
            "rsync": record("lb-02.example.net", certificates=("app.example.com",)),
            "sftp": record(
                "lb-02.example.net", transport="sftp", certificates=("app.example.com",)
            ),
            "https": record(
                "192.0.2.9",
                transport="https",
                allow=("192.0.2.9/32",),
                certificates=("app.example.com",),
            ),
        }
        for transport, entry in lines.items():
            (row,) = self.rows(entry)
            steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
            check = steps[-1].command if transport == "https" else steps[0].command
            for openssl in ("exit 1", "exit 0"):
                with self.subTest(transport=transport, openssl=openssl):
                    self.assertNotEqual(self.run_check(check, openssl), 0)

    def run_check(self, command: str, fake_openssl: str) -> int:
        # Only the pair check is run: the fetching, installing and the
        # directory making before it are replaced by true.
        start = command.index("pub_cert=")
        end = command.find(" &&\n", start)
        check = command[start : end if end != -1 else None]
        with tempfile.TemporaryDirectory() as work:
            tool = Path(work, "openssl")
            tool.write_text("#!/bin/sh\n" + fake_openssl + "\n")
            tool.chmod(0o755)
            env = {"PATH": f"{work}:/usr/bin:/bin", "tmp": work}
            return subprocess.run(  # noqa: S603 - a fixed shell, the line under test
                ["/bin/sh", "-c", check], env=env, capture_output=True, check=False
            ).returncode

    def test_rsync_line_fails_when_the_pair_does_not_check_out(self) -> None:
        code, left = self.run_rsync_line("exit 0")
        self.assertNotEqual(code, 0)
        self.assertEqual(left, [])

    def test_https_writes_the_key_under_a_private_umask_and_checks_the_pair(self) -> None:
        (row,) = self.rows(
            record(
                "192.0.2.9",
                transport="https",
                allow=("192.0.2.9/32",),
                certificates=("app.example.com",),
            )
        )
        _, certificate, key = certificate_receivers.fetch_steps(row, "mgr.example.net")
        self.assertTrue(key.command.startswith("(umask 077; curl "))
        self.assertIn("-o app.example.com/privkey.pem", key.command)
        self.assertIn("openssl pkey -in app.example.com/privkey.pem", key.command)
        self.assertTrue(certificate.command.startswith("(umask 077; curl "))
        self.assertNotIn("openssl", certificate.command)

    def test_sftp_gets_the_pkcs12_pair_by_name_on_linux_and_windows(self) -> None:
        (row,) = self.rows(record("lb-01", transport="sftp", certificates=("app.example.com",)))
        steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
        self.assertEqual(len(steps), 1)
        (step,) = steps
        self.assertIn("sftp -b - -i /root/.ssh/certfetch", step.command)
        self.assertIn("get /app.example.com/app.example.com.pfx", step.command)
        self.assertIn("get /app.example.com/app.example.com.password", step.command)
        self.assertIn('@"', step.windows_command)
        self.assertIn("throw 'sftp failed'", step.windows_command)
        self.assertIn("C:\\certs\\app.example.com\\app.example.com.pfx", step.windows_command)
        self.assertIn("install-pkcs12.ps1", step.note)

    def test_two_pem_certificates_take_two_directories_on_every_line(self) -> None:
        for transport, allow in (("sftp", ()), ("https", ("192.0.2.9/32",))):
            with self.subTest(transport):
                (row,) = self.rows(
                    record(
                        "192.0.2.9",
                        transport=transport,
                        allow=allow,
                        certificates=("a.example.com", "b.example.com"),
                    )
                )
                steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
                posix = "\n".join(step.command for step in steps)
                windows = "\n".join(step.windows_command for step in steps)
                for name in ("a.example.com", "b.example.com"):
                    self.assertIn(f"{name}/privkey.pem", posix)
                    self.assertIn(f"C:\\certs\\{name}\\privkey.pem", windows)
                self.assertNotIn("-o privkey.pem", posix)
                self.assertNotIn("-o C:\\certs\\privkey.pem", windows)
                self.assertNotRegex(posix, r"get /\S+ fullchain")
                self.assertNotIn("C:\\certs\\fullchain.pem", windows)

    def test_a_pem_pair_is_checked_on_windows_as_it_is_on_linux(self) -> None:
        """Review 26-11-05, E04: a fetch between the publisher's two renames installed a mismatch."""

        for transport, allow in (("sftp", ()), ("https", ("192.0.2.9/32",))):
            with self.subTest(transport):
                (row,) = self.rows(
                    record(
                        "lb-02.example.net",
                        transport=transport,
                        allow=allow,
                        certificates=("app.example.com",),
                    )
                )
                steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
                checking = [s for s in steps if "CreateFromPemFile" in s.windows_command]
                self.assertEqual(len(checking), 1)
                command = checking[0].windows_command
                self.assertIn("'C:\\certs\\app.example.com\\fullchain.pem'", command)
                self.assertIn("'C:\\certs\\app.example.com\\privkey.pem'", command)
                self.assertTrue(command.startswith("& {"))
                self.assertTrue(command.endswith("}"))
        (pfx,) = self.rows(record("lb-01", transport="sftp", certificates=("app.example.com",)))
        (step,) = certificate_receivers.fetch_steps(pfx, "mgr.example.net")
        self.assertNotIn("CreateFromPemFile", step.windows_command)

    def test_sftp_checks_the_pair_under_a_private_umask_and_leaves_pkcs12_alone(self) -> None:
        (pem,) = self.rows(
            record("lb-02.example.net", transport="sftp", certificates=("app.example.com",))
        )
        (step,) = certificate_receivers.fetch_steps(pem, "mgr.example.net")
        self.assertTrue(step.command.startswith("(umask 077; mkdir -p app.example.com && sftp "))
        self.assertIn("get /app.example.com/privkey.pem app.example.com/privkey.pem", step.command)
        self.assertIn("openssl pkey -in app.example.com/privkey.pem", step.command)
        (pfx,) = self.rows(record("lb-01", transport="sftp", certificates=("app.example.com",)))
        (step,) = certificate_receivers.fetch_steps(pfx, "mgr.example.net")
        self.assertNotIn("openssl", step.command)

    def test_https_pins_the_interface_and_fetches_under_the_allowlist(self) -> None:
        (row,) = self.rows(record("192.0.2.9", transport="https", allow=("192.0.2.9/32",)))
        steps = certificate_receivers.fetch_steps(row, "mgr.example.net")
        self.assertEqual(steps[0].title, "Once: decide what the fetches trust")
        # No openssl needed: the manager serves its own certificate as a file.
        self.assertEqual(
            steps[0].command,
            "curl -k -o manager-ui.pem https://mgr.example.net/certdist/manager-ui.pem",
        )
        self.assertEqual(
            steps[0].windows_command,
            certificate_receivers.windows_prepared(
                "curl.exe -k -o C:\\certs\\manager-ui.pem "
                "https://mgr.example.net/certdist/manager-ui.pem",
                certificate_receivers.windows_check("curl"),
            ),
        )
        self.assertEqual(steps[0].note.count("\n"), 1)
        self.assertIn("skip this step and drop --cacert", steps[0].note)
        # B306: the password once, in a file curl reads - never on a command line,
        # and not on the list: it is stored from the page that shows it (26-10-14).
        self.assertNotIn("password", " ".join(step.title for step in steps))
        shown = certificate_receivers.password_step("192.0.2.9", "mgr.example.net", "pw-123")
        self.assertIn("machine mgr.example.net login 192.0.2.9 password pw-123", shown.command)
        self.assertIn("install -m 600 /dev/null /root/.certfetch.netrc", shown.command)
        self.assertIn("C:\\certs\\certfetch.netrc", shown.windows_command)
        self.assertIn("--cacert C:\\certs\\manager-ui.pem", steps[1].windows_command)
        self.assertIn("--netrc-file C:\\certs\\certfetch.netrc", steps[1].windows_command)
        self.assertIn(
            "https://mgr.example.net/certdist/192.0.2.9/<certificate>/fullchain.pem",
            steps[1].command,
        )
        self.assertIn("--cacert manager-ui.pem", steps[1].command)
        self.assertIn("--netrc-file /root/.certfetch.netrc", steps[1].command)

    def test_a_receiver_holding_nothing_still_gets_its_commands(self) -> None:
        (row,) = self.rows(record("lb-02.example.net"))
        steps = certificate_receivers.fetch_steps(row, None)
        self.assertIn("crx-lb-02-example-net@<manager>:<certificate>/", steps[0].command)

    def test_the_windows_directory_is_closed_to_all_but_administrators_and_system(self) -> None:
        prepare = certificate_receivers.WINDOWS_MKDIR
        self.assertIn("O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", prepare)
        self.assertIn("Set-Acl -Path C:\\certs -AclObject $acl", prepare)
        self.assertIn("Get-ChildItem C:\\certs -Force) {", prepare)
        lines = prepare.splitlines()
        owner = "icacls C:\\certs\\* /setowner *S-1-5-32-544 /T /C | Out-Null"
        reset = "icacls C:\\certs\\* /reset /T /C | Out-Null"
        self.assertLess(lines.index(owner), lines.index(reset))
        for native in (owner, reset):
            self.assertIn("$LASTEXITCODE", lines[lines.index(native) + 1])
        self.assertIn("throw", prepare)
        self.assertNotIn("Users", prepare)

    def test_every_windows_command_that_writes_follows_the_directory_preparation(self) -> None:
        prepare = certificate_receivers.WINDOWS_MKDIR
        commands: list[tuple[str, str]] = [
            (
                "password",
                certificate_receivers.password_step("r", "m.example.net", "pw").windows_command,
            ),
            *(("key", step.windows_command) for step in certificate_receivers.key_steps("r")),
        ]
        for transport in ("rsync", "sftp", "https"):
            for fmt in ("pem", "pkcs12"):
                record_ = record("r", transport=transport, certificates=("app.example.com",))
                (row,) = self.rows(record_)
                row = replace(row, holds=(certificate_receivers.Held("app.example.com", fmt),))
                for step in certificate_receivers.fetch_steps(row, "m.example.net"):
                    commands.append((f"{transport}/{fmt}", step.windows_command))
        # password 1, ssh-keygen 1, https 3 per format (trust, then two
        # files), sftp 1 per format; the public half is only read, rsync has
        # no Windows command.
        writing = [
            (label, c) for label, c in commands if "C:\\certs" in c and not c.startswith("Get-")
        ]
        self.assertEqual(len(writing), 1 + 1 + 2 * 3 + 2)
        for label, command in writing:
            with self.subTest(label, command=command[:60]):
                lines = command.splitlines()
                self.assertEqual(lines[0], "& {")
                self.assertEqual(lines[1], "$ErrorActionPreference = 'Stop'")
                self.assertEqual(lines[-1], "}")
                self.assertEqual(command.count("& {"), 1)
                body = "\n".join(lines[2:-1])
                self.assertTrue(body.startswith(prepare + "\n"), body[:60])
                rest = body[len(prepare) + 1 :]
                self.assertIn("C:\\certs", rest)
                # Nothing writes before the preparation, and the block is one
                # statement: braces balance.
                self.assertEqual(command.count("{"), command.count("}"))
                if "sftp" in rest or "curl.exe" in rest or "ssh-keygen" in rest:
                    self.assertIn("if ($LASTEXITCODE -ne 0) { throw", rest)
                if '@"' in rest:
                    self.assertLess(rest.index("New-Item"), rest.index('@"'))

    def test_the_key_is_made_on_the_receiver_and_named_after_it_on_both_systems(self) -> None:
        first, second = certificate_receivers.key_steps("lb-02.example.net")
        self.assertEqual(
            first.command,
            "ssh-keygen -t ed25519 -N '' -C lb-02.example.net -f /root/.ssh/certfetch",
        )
        self.assertEqual(
            first.windows_command,
            certificate_receivers.windows_prepared(
                "ssh-keygen -t ed25519 -N '\"\"' -C lb-02.example.net -f C:\\certs\\certfetch",
                certificate_receivers.windows_check("ssh-keygen"),
            ),
        )
        self.assertEqual(second.command, "cat /root/.ssh/certfetch.pub")
        self.assertEqual(second.windows_command, "Get-Content C:\\certs\\certfetch.pub")
        # The first Windows command makes the directory the rest write into.
        self.assertIn(certificate_receivers.WINDOWS_MKDIR, first.windows_command)
        self.assertEqual(certificate_receivers.WINDOWS_TRANSPORTS, {"sftp"})


class TheFormRefuses(unittest.TestCase):
    def payload(self, **fields: str) -> dict[str, Any]:
        values = {"receiver_id": "lb-02.example.net", "transport": "rsync", "public_key": KEY}
        values.update(fields)
        return certificate_receivers.payload(
            values["receiver_id"],
            values["transport"],
            values["public_key"],
            values.get("allow_text", ""),
            certificate_receivers.parse_receiver_rows(block(record("lb-01")))[1],
        )

    def test_an_ssh_transport_takes_the_pasted_line_and_lowercases_the_name(self) -> None:
        payload = self.payload(receiver_id=" LB-02.Example.NET ", public_key=f"\n{KEY}\n")
        self.assertEqual(
            payload,
            {
                "receiver": "lb-02.example.net",
                "action": "add",
                "transport": "rsync",
                "public_key": KEY,
            },
        )

    def test_https_takes_the_allowlist_split_on_lines_and_commas(self) -> None:
        payload = self.payload(
            transport="https",
            public_key="",
            allow_text="192.0.2.9/32\n198.51.100.0/24, 203.0.113.7",
        )
        self.assertEqual(payload["allow"], ["192.0.2.9/32", "198.51.100.0/24", "203.0.113.7"])
        self.assertNotIn("public_key", payload)

    def test_what_is_refused_before_a_job_is_queued(self) -> None:
        cases = {
            "name": dict(receiver_id=""),
            "shape": dict(receiver_id="lb 02"),
            "registered": dict(receiver_id="lb-01"),
            "transport": dict(transport="ftp"),
            "no key": dict(public_key=""),
            "two keys": dict(public_key=f"{KEY}\n{KEY}"),
            "private key": dict(public_key="-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----"),
            "https with key": dict(transport="https", allow_text="192.0.2.9"),
            "https without allow": dict(transport="https", public_key=""),
            "rsync with allow": dict(allow_text="192.0.2.9"),
            "allow all": dict(transport="https", public_key="", allow_text="all"),
            "allow host bits": dict(transport="https", public_key="", allow_text="192.0.2.1/24"),
        }
        for name, fields in cases.items():
            with self.subTest(name), self.assertRaises(certificate_receivers.ReceiverProblem):
                self.payload(**fields)

    def test_an_allow_entry_that_is_not_an_address_is_said_on_the_form(self) -> None:
        with self.assertRaises(certificate_receivers.ReceiverProblem) as caught:
            self.payload(transport="https", public_key="", allow_text="192.0.2.9, all")
        self.assertIn("[1] is not an address or network: 'all'", str(caught.exception))
        self.assertIn("192.0.2.0/24", str(caught.exception))

    def test_a_registered_name_says_its_transport_and_what_to_do_instead(self) -> None:
        with self.assertRaises(certificate_receivers.ReceiverProblem) as caught:
            self.payload(receiver_id="lb-01")
        self.assertEqual(
            str(caught.exception),
            "lb-01 already fetches over rsync. Publish more certificates to it using the "
            "existing rsync way from the registry. To change the transport mode, remove it first.",
        )

    def test_a_removal_needs_a_registered_receiver_nothing_names(self) -> None:
        rows = certificate_receivers.parse_receiver_rows(
            block(
                record("lb-01", certificates=("app.example.com",)),
                record("lb-02.example.net"),
            )
        )[1]
        self.assertEqual(
            certificate_receivers.removal("lb-02.example.net", rows),
            {"receiver": "lb-02.example.net", "action": "remove"},
        )
        for name in ("lb-01", "nobody"):
            with self.subTest(name), self.assertRaises(certificate_receivers.ReceiverProblem):
                certificate_receivers.removal(name, rows)


class TheActivityLine(unittest.TestCase):
    def test_each_job_state_has_its_sentence(self) -> None:
        running = queued(
            operation="cert_receiver",
            cluster=None,
            state="running",
            payload={"receiver": "lb-02.example.net", "action": "add"},
        )
        done = replace(
            running,
            id=2,
            state="done",
            outcome="done",
            result={"outcome": "done", "result": {"layers": []}, "error": None},
        )
        refused = replace(
            running,
            id=3,
            state="done",
            outcome="failed",
            result={"outcome": "failed", "result": None, "error": {"code": "x", "message": "no"}},
        )
        partial = replace(
            running,
            id=4,
            state="done",
            outcome="partial",
            payload={"receiver": "lb-02.example.net", "action": "remove"},
            result={
                "outcome": "partial",
                "result": {"layers": [{"layer": "account", "state": "failed", "detail": "busy"}]},
                "error": None,
            },
        )
        activity = certificate_receivers.recent_activity(
            [running, done, refused, partial], writes=True
        )
        self.assertEqual(
            [(item.tone, item.label, item.message) for item in activity],
            [
                ("info", "Registering lb-02.example.net", ""),
                ("healthy", "Registered lb-02.example.net", ""),
                ("critical", "Registering lb-02.example.net failed", "no"),
                ("warning", "Removing lb-02.example.net: a layer was left", "busy"),
            ],
        )
        self.assertEqual(
            [item.badge for item in activity],
            ["Registering", "Registered", "Registration failed", "A layer was left"],
        )
        self.assertEqual([item.busy for item in activity], [True, False, False, False])

    def test_a_new_key_is_called_what_it_is(self) -> None:
        running = queued(
            operation="cert_receiver",
            cluster=None,
            state="running",
            payload={
                "receiver": "lb-02.example.net",
                "action": "key",
                "public_key": "ssh-ed25519 A",
            },
        )
        activity = certificate_receivers.recent_activity([running], writes=True)
        self.assertEqual(activity[0].label, "Replacing the key for lb-02.example.net")

    def test_a_new_secret_is_called_what_it_is(self) -> None:
        """26-10-14: the row said *Removing* while a new secret was set."""

        running = queued(
            operation="cert_receiver",
            cluster=None,
            state="running",
            payload={"receiver": "192.0.2.9", "action": "secret", "secret_hash": "$y$"},
        )
        done = replace(
            running,
            id=2,
            state="done",
            outcome="done",
            result={"outcome": "done", "result": {"layers": []}, "error": None},
        )
        activity = certificate_receivers.recent_activity([running, done], writes=True)
        self.assertEqual(
            [(item.label, item.badge) for item in activity],
            [
                ("Setting a new secret for 192.0.2.9", "Setting a new secret"),
                ("New secret set for 192.0.2.9", "New secret set"),
            ],
        )


class WhatTheRowsCarry(unittest.TestCase):
    """A job's state sits on the row it concerns, or on a row of its own."""

    def activity(self, *jobs: tuple[str, str, str]) -> tuple[Any, ...]:
        items = []
        for index, (receiver, action, tone) in enumerate(jobs):
            items.append(certificate_receivers.Activity(index + 1, receiver, action, "", tone, ""))
        return tuple(items)

    def rows(self) -> tuple[Any, ...]:
        return certificate_receivers.parse_receiver_rows(
            block(record("lb-01"), record("lb-02.example.net"))
        )[1]

    def test_a_running_job_is_always_on_its_row_and_a_registration_has_a_row_of_its_own(
        self,
    ) -> None:
        on_rows, ghosts = certificate_receivers.on_the_rows(
            self.rows(),
            self.activity(
                ("lb-03.example.net", "add", "info"),
                ("lb-02.example.net", "remove", "info"),
            ),
        )
        self.assertEqual(set(on_rows), {"lb-02.example.net"})
        self.assertEqual([g.receiver for g in ghosts], ["lb-03.example.net"])

    def test_a_failure_is_shown_only_while_it_is_the_newest_job(self) -> None:
        newest_failed = self.activity(
            ("lb-03.example.net", "add", "critical"),
            ("lb-02.example.net", "remove", "critical"),
        )
        on_rows, ghosts = certificate_receivers.on_the_rows(self.rows(), newest_failed)
        self.assertEqual(on_rows, {})
        self.assertEqual([g.receiver for g in ghosts], ["lb-03.example.net"])

        older_failed = self.activity(
            ("lb-01", "add", "healthy"),
            ("lb-02.example.net", "remove", "critical"),
        )
        on_rows, ghosts = certificate_receivers.on_the_rows(self.rows(), older_failed)
        self.assertEqual((on_rows, ghosts), ({}, ()))

    def test_a_verdict_older_than_an_hour_is_history(self) -> None:
        from datetime import UTC, datetime, timedelta

        now = datetime.now(UTC)
        fresh = certificate_receivers.Activity(
            1, "lb-03.example.net", "add", "", "critical", "", now - timedelta(minutes=50)
        )
        stale = certificate_receivers.Activity(
            2, "lb-03.example.net", "add", "", "critical", "", now - timedelta(minutes=70)
        )
        _, ghosts = certificate_receivers.on_the_rows(self.rows(), (fresh,), now=now)
        self.assertEqual([g.job_id for g in ghosts], [1])
        _, ghosts = certificate_receivers.on_the_rows(self.rows(), (stale,), now=now)
        self.assertEqual(ghosts, ())

    def test_a_row_carries_its_newest_job_only(self) -> None:
        on_rows, _ = certificate_receivers.on_the_rows(
            self.rows(),
            self.activity(
                ("lb-02.example.net", "remove", "info"),
                ("lb-02.example.net", "remove", "critical"),
            ),
        )
        self.assertEqual(on_rows["lb-02.example.net"].job_id, 1)


class ReceiverRouteTestCase(DeleteRouteTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.records = [
            record("lb-01", transport="sftp", certificates=("app.example.com",)),
            record("lb-02.example.net"),
        ]
        self.activity: list[Any] = []
        for patch in (
            mock.patch(
                "haprion_ui.db.cluster_certificates",
                side_effect=lambda *_a, **_k: [
                    replace(
                        certificate_reading(),
                        result={**certificate_reading().result, "registry": block(*self.records)},
                    )
                ],
            ),
            mock.patch(
                "haprion_ui.db.operation_jobs", side_effect=lambda *_a, **_k: list(self.activity)
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def writing_client(
        self, *, role: str = "admin", writes: bool = True, clusters: tuple[str, ...] = ("alpha",)
    ) -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(replace(configuration(), management_writes=writes, clusters=clusters))
        self.sign_in(client)
        return client

    def add(self, client: Any, **fields: str) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE])
        data = {
            "receiver": "lb-03.example.net",
            "transport": "rsync",
            "public_key": KEY,
            "allow": "",
            "idempotency_key": str(uuid4()),
            auth.CSRF_FIELD: token,
        }
        data.update(fields)
        return client.post("/certificates/receivers/new", data=data, follow_redirects=False)

    def remove(self, client: Any, receiver: str, *, token: str | None = None) -> Any:
        token = auth.csrf_token(client.cookies[auth.SESSION_COOKIE]) if token is None else token
        return client.post(
            "/certificates/receivers/remove",
            data={"receiver": receiver, "idempotency_key": str(uuid4()), auth.CSRF_FIELD: token},
            follow_redirects=False,
        )


class ThePage(ReceiverRouteTestCase):
    def test_it_lists_the_rows_with_their_commands_and_links_to_the_form(self) -> None:
        page = self.writing_client().get("/certificates/receivers").text

        self.assertIn("<h1>Receivers</h1>", page)
        self.assertIn("<strong>lb-01</strong>", page)
        self.assertIn('app.example.com <span class="target-kind">pkcs12</span>', page)
        self.assertIn("get /app.example.com/app.example.com.pfx", page)
        self.assertIn("crx-lb-02-example-net@mgr.example.net:&lt;certificate&gt;/", page)
        # The examples live in the source tree, not on the manager: not named here.
        self.assertNotIn("Ready-made", page)
        # In use: no Remove; nothing yet: Remove.
        self.assertIn('title="Use Remove from… on the certificate first"', page)
        self.assertIn('name="receiver" value="lb-02.example.net"', page)
        self.assertIn('href="/certificates/receivers/new">Register a receiver</a>', page)
        # The form is its own page: nothing from before the job is here.
        self.assertNotIn("Register the receiver", page)
        self.assertNotIn("ssh-keygen", page)
        self.assertNotIn("legacy-layout receiver is migrated", page)

    def test_the_form_is_its_own_page_with_the_key_steps_for_both_systems(self) -> None:
        page = self.writing_client().get("/certificates/receivers/new").text

        self.assertIn("<h1>Register a receiver</h1>", page)
        self.assertIn("Register the receiver", page)
        self.assertIn('href="/certificates/receivers">Cancel', page)
        self.assertIn('data-os="linux">Linux:</span>', page)
        self.assertIn("Windows (PowerShell as Administrator, OpenSSH client installed):", page)
        self.assertIn(
            "ssh-keygen -t ed25519 -N &#39;&#34;&#34;&#39; -C &lt;receiver&gt; -f C:\\certs\\certfetch",
            page,
        )
        self.assertIn("Get-Content C:\\certs\\certfetch.pub", page)
        self.assertIn('value="sftp" checked data-transport-choice data-windows>', page)
        self.assertIn('value="rsync" data-transport-choice>', page)
        # sftp is preset, so the Windows pair is visible; the transport help says why.
        self.assertNotIn('data-os="windows" hidden', page)
        self.assertIn("Can hold any certificate, wildcards included", page)
        self.assertNotIn("Fetch commands", page)

    def test_a_reader_reads_the_list_and_the_commands_without_a_control_or_a_secret(self) -> None:
        self.activity = []
        reader = self.writing_client(role="reader")
        page = reader.get("/certificates/receivers").text
        main = page[page.index("<main") : page.index("</main>")]

        self.assertIn("<strong>lb-01</strong>", main)
        self.assertIn("<strong>lb-02.example.net</strong>", main)
        self.assertIn("Fetch commands", main)
        self.assertIn("get /app.example.com/app.example.com.pfx", main)
        for control in (
            "<form",
            "Register a receiver",
            "New secret",
            "Replace SSH key",
            ">Remove<",
            "Dismiss",
            "/receivers/new",
            "/receivers/key",
        ):
            self.assertNotIn(control, main)
        self.assertEqual(secrets_in_page(page), [])

        for path in ("new", "secret", "key", "remove"):
            response = self.remove(reader, "lb-01")
            self.assertEqual(response.status_code, 403)
            response = reader.post(
                f"/certificates/receivers/{path}",
                data={
                    "receiver": "lb-01",
                    "transport": "rsync",
                    "public_key": KEY,
                    "idempotency_key": str(uuid4()),
                    auth.CSRF_FIELD: auth.csrf_token(reader.cookies[auth.SESSION_COOKIE]),
                },
                follow_redirects=False,
            )
            self.assertEqual(response.status_code, 403, path)

    def test_an_admin_is_given_the_controls_and_no_secret_either(self) -> None:
        page = self.writing_client().get("/certificates/receivers").text
        for control in ("Register a receiver", "Replace SSH key", ">Remove<"):
            self.assertIn(control, page)
        self.assertEqual(secrets_in_page(page), [])

    def test_the_form_hides_windows_for_rsync_before_any_script_runs(self) -> None:
        response = self.add(self.writing_client(), public_key="not a key")
        self.assertIn('data-os="windows" hidden', response.text)

    def test_the_gates_are_the_registry_s(self) -> None:
        reader = self.writing_client(role="reader")
        self.assertEqual(reader.get("/certificates/receivers").status_code, 200)
        self.assertEqual(reader.get("/certificates/receivers/key").status_code, 403)
        self.assertEqual(
            self.writing_client(writes=False).get("/certificates/receivers/new").status_code, 404
        )
        client = self.writing_client()
        self.assertEqual(self.remove(client, "lb-02.example.net", token="bad").status_code, 403)

    def test_the_certificate_form_links_here_and_lists_receivers_one_per_row(self) -> None:
        page = self.writing_client().get("/certificates/new").text
        self.assertIn('href="/certificates/receivers">Manage receivers and BMCs</a>', page)
        self.assertEqual(
            self.writing_client(role="reader").get("/certificates/receivers/new").status_code,
            403,
        )
        self.assertIn('<span class="target-what">receiver · sftp</span>', page)
        self.assertIn('href="/certificates?view=registry">Cancel</a>', page)

    def test_the_registry_page_offers_the_button(self) -> None:
        page = self.writing_client().get("/certificates?view=registry").text
        self.assertIn('href="/certificates/receivers">Receivers</a>', page)


class TheJobs(ReceiverRouteTestCase):
    def test_registering_queues_one_add_job_and_audits_the_name_not_the_key(self) -> None:
        response = self.add(self.writing_client())

        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/certificates/receivers")
        self.assertEqual(len(self.queued), 1)
        self.assertEqual(self.queued[0]["operation"], "cert_receiver")
        self.assertEqual(
            self.queued[0]["payload"],
            {
                "receiver": "lb-03.example.net",
                "action": "add",
                "transport": "rsync",
                "public_key": KEY,
            },
        )
        self.assertEqual(self.audit[-1], "queue_job")

    def test_a_busy_certificate_slot_is_said_on_the_page(self) -> None:
        # The receiver's form is drawn again after the connection is given back.
        with mock.patch("haprion_ui.db.queue_job", side_effect=db.CertificateBusy()):
            response = self.add(self.writing_client())
        self.assertEqual(response.status_code, 200)
        self.assertIn("already running", response.text)

    def test_an_https_receiver_carries_its_allowlist(self) -> None:
        self.add(
            self.writing_client(),
            receiver="192.0.2.9",
            transport="https",
            public_key="",
            allow="192.0.2.9/32",
        )
        self.assertEqual(self.queued[0]["payload"]["allow"], ["192.0.2.9/32"])

    def password_on(self, page: str) -> str:
        found = re.search(r"login \S+ password ([A-Za-z0-9_-]{32})(?![A-Za-z0-9_-])", page)
        if found is None:
            self.fail("no password on the page")
        return found.group(1)

    def assert_hash_of(self, hashed: str, password: str) -> None:
        self.assertEqual(crypt(password, hashed), hashed)

    def test_an_https_receiver_s_password_is_shown_once_and_only_its_hash_queued(self) -> None:
        """B306 (security review S03): the job row is stored, so it carries the hash."""

        response = self.add(
            self.writing_client(),
            receiver="192.0.2.9",
            transport="https",
            public_key="",
            allow="192.0.2.9/32",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        password = self.password_on(response.text)
        payload = self.queued[0]["payload"]
        self.assertNotIn(password, json.dumps(payload))
        self.assert_hash_of(payload["secret_hash"], password)
        page = self.writing_client().get("/certificates/receivers").text
        self.assertNotIn(password, page)

    def test_a_new_secret_is_for_an_https_receiver_and_shown_once(self) -> None:
        self.records.append(record("192.0.2.9", transport="https", allow=("192.0.2.9/32",)))
        client = self.writing_client()
        page = client.get("/certificates/receivers").text
        self.assertIn('action="/certificates/receivers/secret"', page)

        def ask(receiver: str) -> Any:
            return client.post(
                "/certificates/receivers/secret",
                data={
                    "receiver": receiver,
                    "idempotency_key": str(uuid4()),
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                },
                follow_redirects=False,
            )

        refused = ask("lb-02.example.net")
        self.assertIn("is not an https receiver", refused.text)
        self.assertEqual(self.queued, [])

        response = ask("192.0.2.9")
        password = self.password_on(response.text)
        # Answered at the form's address: nothing may ask for it again, and the
        # password is a page of its own - not the list with a box on top, which
        # showed the step twice and a job state that stood still (26-10-14).
        self.assertIn(" data-answered>", response.text.split("<head>")[0])
        self.assertNotIn("haproxy-live", response.text)
        self.assertNotIn('http-equiv="refresh"', response.text)
        self.assertIn("<h1>Password for 192.0.2.9</h1>", response.text)
        self.assertNotIn("receiver-table", response.text)
        self.assertEqual(response.text.count("certfetch.netrc -Value"), 1)
        self.assertIn('href="/certificates/receivers">Done</a>', response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertNotIn(" data-answered", page.split("<head>")[0])
        self.assertEqual(self.queued[0]["payload"]["action"], "secret")
        self.assert_hash_of(self.queued[0]["payload"]["secret_hash"], password)

    def test_a_new_key_is_for_an_ssh_receiver_and_keeps_the_rest(self) -> None:
        """26-10-18: *Replace SSH key* queues the pasted line and nothing else."""

        self.records.append(record("192.0.2.9", transport="https", allow=("192.0.2.9/32",)))
        client = self.writing_client()
        listing = client.get("/certificates/receivers").text
        self.assertIn('href="/certificates/receivers/key?receiver=lb-02.example.net"', listing)
        self.assertNotIn("/certificates/receivers/key?receiver=192.0.2.9", listing)
        page = client.get("/certificates/receivers/key?receiver=lb-02.example.net").text
        self.assertIn("<h1>Replace the SSH key</h1>", page)

        def ask(receiver: str, public_key: str) -> Any:
            return client.post(
                "/certificates/receivers/key",
                data={
                    "receiver": receiver,
                    "public_key": public_key,
                    "idempotency_key": str(uuid4()),
                    auth.CSRF_FIELD: auth.csrf_token(client.cookies[auth.SESSION_COOKIE]),
                },
                follow_redirects=False,
            )

        self.assertIn("192.0.2.9 has no SSH key to replace", ask("192.0.2.9", KEY).text)
        # A name the registry does not have is not said back, from a form or from the address.
        for said in (
            ask("forged-name.example.net", KEY).text,
            client.get("/certificates/receivers/key?receiver=forged-name.example.net").text,
        ):
            self.assertIn("That receiver is not registered", said)
            self.assertNotIn("forged-name", said)
        self.assertIn(
            "192.0.2.9 has no SSH key to replace",
            client.get("/certificates/receivers/key?receiver=192.0.2.9").text,
        )
        # A registry that cannot be read says so, and not that the receiver is not registered.
        with mock.patch("haprion_ui.pages.certificates.registry_overview", return_value=None):
            unread = ask("192.0.2.9", KEY).text
        self.assertIn("The registry could not be read", unread)
        self.assertNotIn("not registered", unread)
        wrong = ask("lb-02.example.net", "not a key")
        self.assertIn("The pasted text does not hold a public key in OpenSSH", wrong.text)
        self.assertIn(">not a key</textarea>", wrong.text)
        self.assertEqual(self.queued, [])

        response = ask("lb-02.example.net", KEY)

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            self.queued[0]["payload"],
            {"receiver": "lb-02.example.net", "action": "key", "public_key": KEY},
        )
        self.assertEqual(self.audit[-1], "queue_job")

    def test_a_refused_form_is_drawn_again_with_what_was_typed(self) -> None:
        response = self.add(self.writing_client(), public_key="not a key")

        self.assertEqual(response.status_code, 200)
        self.assertIn("not a public key in OpenSSH", response.text)
        self.assertIn('value="lb-03.example.net"', response.text)
        self.assertEqual(self.queued, [])

    def test_removing_queues_one_remove_job_for_a_receiver_nothing_names(self) -> None:
        response = self.remove(self.writing_client(), "lb-02.example.net")

        self.assertEqual(response.status_code, 303)
        self.assertEqual(
            self.queued[0]["payload"], {"receiver": "lb-02.example.net", "action": "remove"}
        )

    def test_removing_a_receiver_in_use_is_refused_on_the_page(self) -> None:
        response = self.remove(self.writing_client(), "lb-01")

        self.assertEqual(response.status_code, 200)
        self.assertIn("still receives app.example.com", response.text)
        self.assertEqual(self.queued, [])

    def failed(self, receiver: str, action: str, *, job_id: int = 7) -> Any:
        return replace(
            queued(
                operation="cert_receiver",
                cluster=None,
                state="done",
                payload={"receiver": receiver, "action": action},
            ),
            id=job_id,
            outcome="failed",
            result={
                "outcome": "failed",
                "result": None,
                "error": {"code": "receiver_unresolvable", "message": "does not resolve"},
            },
        )

    def test_a_failed_registration_is_a_row_of_its_own_with_the_helper_s_words(self) -> None:
        self.activity = [self.failed("lb-03.example.net", "add")]

        page = self.writing_client().get("/certificates/receivers").text

        self.assertIn('<tr class="receiver-row receiver-ghost" data-receiver-ghost="7">', page)
        self.assertIn("<strong>lb-03.example.net</strong>", page)
        self.assertIn('data-receiver-dismiss="7"', page)
        self.assertIn(
            '<span>Registration failed</span><span aria-hidden="true">·</span>'
            '<a href="/jobs?job=7#job-7">Job 7</a></span> '
            '<small class="receiver-job-message">does not resolve</small>',
            page,
        )
        self.assertNotIn("preview-notice", page)

    def test_a_running_removal_spins_on_its_row_and_a_failed_one_is_a_badge_there(self) -> None:
        running = queued(
            operation="cert_receiver",
            cluster=None,
            state="running",
            payload={"receiver": "lb-02.example.net", "action": "remove"},
        )
        self.activity = [replace(running, id=8)]
        page = self.writing_client().get("/certificates/receivers").text
        self.assertIn('data-busy="lb-02.example.net"><span class="badge-spinner"', page)
        self.assertIn(
            '<span>Removing</span><span aria-hidden="true">·</span><a href="/jobs?job=8#job-8">Job 8</a>',
            page,
        )
        self.assertNotIn("receiver-ghost", page)

        self.activity = [self.failed("lb-02.example.net", "remove", job_id=9)]
        page = self.writing_client().get("/certificates/receivers").text
        self.assertIn(
            '<span>Removal failed</span><span aria-hidden="true">·</span><a href="/jobs?job=9#job-9">Job 9</a>',
            page,
        )
        self.assertNotIn("receiver-ghost", page)


class AJobThatDoesNotFinishByItself(ReceiverRouteTestCase):
    """Review 26-10-29 (rig): a held job spun on its row and the pages redrew every 3 s."""

    def test_the_row_says_held_or_no_worker_without_the_spinner(self) -> None:
        removing = queued(
            operation="cert_receiver",
            cluster=None,
            state="running",
            payload={"receiver": "lb-02.example.net", "action": "remove"},
        )
        for stuck, label, tone in (
            (held_job, jobs.HELD, "warning"),
            (workerless_job, jobs.NO_WORKER, "critical"),
        ):
            with self.subTest(state=stuck.__name__):
                (item,) = certificate_receivers.recent_activity([stuck(removing)], writes=True)
                self.assertEqual((item.badge, item.tone), (label, tone))
                self.assertTrue(item.busy)
                self.assertFalse(item.working)
                self.activity = [replace(stuck(removing), id=8)]
                page = self.writing_client().get("/certificates/receivers").text
                self.assertIn(f'data-busy="lb-02.example.net"><span>{label}</span>', page)

    def test_neither_page_redraws_itself_for_a_held_certificate_job(self) -> None:
        held = held_job(queued(operation="cert_issue", cluster=None, payload={}))
        running = queued(operation="cert_issue", cluster=None, state="running", payload={})
        for path in ("/certificates/receivers", "/settings"):
            with self.subTest(path):
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
                    self.assertIn('name="haproxy-live"', self.writing_client().get(path).text)
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[held]):
                    page = self.writing_client().get(path).text
                self.assertNotIn('name="haproxy-live"', page)
