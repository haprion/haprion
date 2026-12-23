"""``haprion-settings apply`` without a database: the file and the answer (Fas 23, B293).

The writes are held against the real schema in `test_database_integration`
(`TheSettingsFromAFile`); this holds what the file may say, and the answer's
shape against the fixture the contract suite validates against
`schemas/v1/haprion-settings-apply`.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from haprion import oidc

from haprion_ui import (
    config,
    db,
    feature_switch,
    oidc_web,
    settings_apply,
    settings_tool,
    tool_answer,
    vpatch_form,
)
from haprion_ui.settings_apply import ApplyError, Outcome
from tests.contract_schema import assert_contract
from tests.test_virtual_patching_pages import URL, patch_source, patching_state

FIXTURE = Path(__file__).resolve().parents[2] / "fixtures/haprion-settings-apply/valid/done.json"


class TheFile(unittest.TestCase):
    def write(self, text: str, mode: int = 0o600) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "settings.yaml"
        path.write_text(text)
        path.chmod(mode)
        return path

    def test_a_good_file_is_read_and_a_section_left_out_is_left_alone(self) -> None:
        wanted = settings_apply.read_file(
            self.write(
                "status_access: [192.0.2.10, 198.51.100.0/24]\nfeatures:\n  waf_engine: false\n"
            )
        )

        self.assertEqual(wanted.status_access, ("192.0.2.10/32", "198.51.100.0/24"))
        self.assertEqual(wanted.features, {"waf_engine": False})
        self.assertIsNone(wanted.oidc)

    def test_an_empty_list_switches_status_off(self) -> None:
        self.assertEqual(
            settings_apply.read_file(self.write("status_access: []\n")).status_access, ()
        )

    def test_what_the_file_refuses(self) -> None:
        for text, said in (
            ("{}\n", "holds status_access"),
            ("colours: true\n", "unknown section"),
            ("status_access: [192.0.2.1/24]\n", "host bits"),
            ("features:\n  dark_mode: true\n", "no feature dark_mode"),
            ("features:\n  waf_engine: 'yes'\n", "true or false"),
            ("oidc:\n  issuer: https://idp.example.com\n  colour: red\n", "unknown field"),
            ("oidc:\n  enabled: 'on'\n", "true or false"),
            ("oidc:\n  client_id: 7\n", "must be text"),
            ("oidc:\n  auto_create: false\n", "auto_create is gone"),
        ):
            with self.subTest(said), self.assertRaises(ApplyError) as raised:
                settings_apply.read_file(self.write(text))
            self.assertIn(said, str(raised.exception))

    def test_a_client_secret_others_may_read_is_refused(self) -> None:
        text = "oidc:\n  client_secret: the secret\n"

        with self.assertRaises(ApplyError) as raised:
            settings_apply.read_file(self.write(text, mode=0o640))

        self.assertIn("0600", str(raised.exception))
        settings_apply.read_file(self.write("oidc:\n  enabled: false\n", mode=0o644))


def stored_provider() -> db.OidcProvider:
    return db.OidcProvider(
        enabled=False,
        issuer="https://idp.example.com/realms/main",
        client_id="haprion",
        client_secret_sealed=b"sealed",
        key_id="k1",
        auth_method="client_secret_basic",
        scopes="openid",
        username_claim="preferred_username",
        groups_claim="groups",
        admin_group="admins",
        reader_group=None,
        button_text="Sign in",
        prompt_login=False,
        logout_mode="app",
        local_login="break_glass_only",
        ca_pem=None,
        revision=3,
        verified_revision=3,
        updated_at=datetime.now(UTC),
        updated_by="admin",
    )


def a_ca_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Example CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class TheIdentity(unittest.TestCase):
    def test_the_issuer_is_compared_as_it_is_stored(self) -> None:
        self.assertEqual(
            settings_apply._identity(
                {"issuer": " https://idp.example.com/realms/main "}, stored_provider()
            ),
            ("https://idp.example.com/realms/main", "haprion", None),
        )

    def test_a_new_ca_is_a_new_identity_and_a_blank_one_is_none(self) -> None:
        stored = stored_provider()

        self.assertEqual(settings_apply._identity({"ca_pem": " X \n"}, stored)[2], "X")
        self.assertIsNone(settings_apply._identity({"ca_pem": "  "}, stored)[2])

    def test_a_file_with_a_new_ca_and_the_secret_replaces_the_secret(self) -> None:
        """Review 26-10-30, E3: the secret in the file was dropped, and the save refused."""

        pem = a_ca_pem()
        with (
            mock.patch.object(db, "oidc_provider", return_value=stored_provider()),
            mock.patch.object(
                oidc_web, "read_public_key", return_value=mock.Mock(key_id="0123456789abcdef")
            ),
            mock.patch.object(oidc, "seal_client_secret", return_value=b"sealed-again"),
            mock.patch.object(db, "save_oidc_provider", return_value=0),
            mock.patch.object(db, "record_audit_event"),
        ):
            answer = settings_apply.apply_oidc(
                mock.Mock(),
                {"ca_pem": pem, "client_secret": "the secret"},
                actor="admin",
                check=True,
                public_key=Path("/nonexistent/public.pem"),
                replace_secret=False,
                piped_secret=None,
            )

        assert answer is not None  # noqa: S101 - the file changes the CA
        self.assertEqual(answer["sealing"], "replaced")
        self.assertIn("client_secret", answer["fields"])
        self.assertIn("ca_pem", answer["fields"])


class TheSessionsItEnded(unittest.TestCase):
    def test_turning_sign_in_off_says_how_many_sessions_ended(self) -> None:
        """Review 26-10-30, R4: the count was in the audit row only."""

        with (
            mock.patch.object(
                db, "oidc_provider", return_value=replace(stored_provider(), enabled=True)
            ),
            mock.patch.object(db, "set_oidc_enabled", return_value=3),
            mock.patch.object(db, "record_audit_event"),
        ):
            answer = settings_apply.apply_oidc(
                mock.Mock(),
                {"enabled": False},
                actor="admin",
                check=False,
                public_key=None,
                replace_secret=False,
                piped_secret=None,
            )

        assert answer is not None  # noqa: S101 - the file turns it off
        self.assertEqual(answer["sessions_ended"], 3)


class TheCheckAsksWhatTheRunAsks(unittest.TestCase):
    """K06: `--check` for the provider ran neither the database's guard nor Verify."""

    def check(
        self,
        wanted: dict[str, object],
        *,
        stored: db.OidcProvider | None = None,
        verify: Any = None,
        enabling: Any = None,
    ) -> tuple[dict[str, Any] | None, Any]:
        connection = mock.Mock()
        with (
            mock.patch.object(db, "oidc_provider", return_value=stored or stored_provider()),
            mock.patch.object(db, "set_oidc_enabled", **(enabling or {"return_value": 0})),
            mock.patch.object(db, "record_audit_event"),
            mock.patch.object(db, "record_oidc_verified", return_value=True),
        ):
            answer = settings_apply.apply_oidc(
                connection,
                wanted,
                actor="admin",
                check=True,
                public_key=None,
                replace_secret=False,
                piped_secret=None,
                verify=verify,
            )
        return answer, connection

    def test_the_guard_that_refuses_turning_it_on_refuses_in_a_check_too(self) -> None:
        refusing = {"side_effect": db.ProviderRefused("Mark an active admin as break-glass first")}
        stored = replace(stored_provider(), verified_revision=3)

        with self.assertRaisesRegex(settings_apply.ApplyError, "break-glass first"):
            self.check(
                {"enabled": True, "interface_url": "https://mgr.example.com"},
                stored=stored,
                enabling=refusing,
            )

    def test_verify_is_asked_and_its_refusal_is_the_checks(self) -> None:
        asked: list[db.OidcProvider] = []

        def verify(
            provider: db.OidcProvider, _redirect: str
        ) -> tuple[bool, list[dict[str, Any]], str]:
            asked.append(provider)
            return False, [{"name": "discovery", "ok": False, "message": "no answer"}], ""

        stored = replace(stored_provider(), verified_revision=0)
        with self.assertRaisesRegex(settings_apply.ApplyError, "did not pass Verify"):
            self.check(
                {"enabled": True, "interface_url": "https://mgr.example.com"},
                stored=stored,
                verify=verify,
            )
        self.assertEqual(len(asked), 1)

    def test_a_check_that_passes_keeps_nothing(self) -> None:
        stored = replace(stored_provider(), verified_revision=3)

        answer, connection = self.check(
            {"enabled": True, "interface_url": "https://mgr.example.com"}, stored=stored
        )

        assert answer is not None  # noqa: S101 - the file turns it on
        self.assertIs(answer["enabled"], True)
        connection.commit.assert_not_called()
        connection.rollback.assert_called()


class TheCheckKeepsNoLockWhileItAsksTheProvider(unittest.TestCase):
    """W07: Verify is a network call with a timeout, and the sign-in page reads the row."""

    WANTED = {
        "button_text": "Log in",
        "enabled": True,
        "interface_url": "https://mgr.example.com",
    }

    def run_check(self, ok: bool) -> tuple[list[str], str]:
        events: list[str] = []

        def verify(
            _provider: db.OidcProvider, _redirect: str
        ) -> tuple[bool, list[dict[str, Any]], str]:
            events.append("verify")
            return ok, [{"name": "discovery", "ok": ok, "message": "no answer"}], ""

        def save(*_args: Any, **_kwargs: Any) -> int:
            events.append("save")
            return 0

        said = ""
        with (
            mock.patch.object(
                db, "oidc_provider", return_value=replace(stored_provider(), verified_revision=0)
            ),
            mock.patch.object(db, "save_oidc_provider", side_effect=save),
            mock.patch.object(db, "set_oidc_enabled", return_value=0),
            mock.patch.object(db, "record_audit_event"),
            mock.patch.object(db, "record_oidc_verified", return_value=True),
        ):
            try:
                settings_apply.apply_oidc(
                    mock.Mock(),
                    self.WANTED,
                    actor="admin",
                    check=True,
                    public_key=None,
                    replace_secret=False,
                    piped_secret=None,
                    verify=verify,
                )
            except settings_apply.ApplyError as error:
                said = str(error)
        return events, said

    def test_the_provider_is_asked_before_the_row_is_written(self) -> None:
        events, _ = self.run_check(ok=True)

        self.assertEqual(events[:2], ["verify", "save"])

    def test_a_failed_verify_says_the_settings_would_be_saved(self) -> None:
        events, said = self.run_check(ok=False)

        self.assertEqual(events[0], "verify")
        self.assertIn("did not pass Verify", said)
        self.assertNotIn("were saved", said)
        self.assertIn("would be saved", said)


class TheColoursSwitch(unittest.TestCase):
    """Review 26-10-30, E2 (B410): the switch is never locked, whatever the cluster count."""

    def readings(self, count: int) -> feature_switch.Readings:
        return feature_switch.Readings(
            backup_overview=lambda: None,
            objects=lambda: [],
            restore_waiting=lambda: False,
        )

    def test_it_can_be_turned_on_with_seven_clusters(self) -> None:
        row = SimpleNamespace(enabled=False, remembered={})
        with (
            mock.patch.object(db, "feature_switches", return_value={"cluster_colours": row}),
            mock.patch.object(db, "set_feature_switch", return_value=True),
            mock.patch.object(db, "record_audit_event"),
        ):
            flipped = settings_apply.apply_features(
                object(), {"cluster_colours": True}, actor="t", readings=self.readings(7)
            )

        self.assertEqual(flipped, {"cluster_colours": True})


class WhereThePatchesComeFrom(unittest.TestCase):
    """B628, B633: the sources are kept with the switch, and one job carries both."""

    NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
    MIRROR = "https://hub.example.com/"

    def asked(self, text: str) -> settings_apply.Patching:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "settings.yaml")
            path.write_text(f"virtual_patching: {text}\n")
            found = settings_apply.read_file(path).patching
        if found is None:
            self.fail("the section was not read")
        return found

    def listed(self, *sources: tuple[str, str, int]) -> list[dict[str, Any]]:
        return [{"source": name, "url": url, "every_hours": hours} for name, url, hours in sources]

    def run_with(
        self,
        text: str,
        *,
        wanted: bool | None = None,
        state: Any = None,
        sources: list[dict[str, Any]] | None = None,
    ) -> tuple[Any, list[Any], list[Any]]:
        remembered = {"every_hours": 4, "other": 1, **({"sources": sources} if sources else {})}
        row = db.FeatureSwitch("virtual_patching", True, remembered, self.NOW, None)
        queued: list[Any] = []
        with (
            mock.patch.object(db, "feature_switches", return_value={"virtual_patching": row}),
            mock.patch.object(db, "operation_jobs", return_value=[]),
            mock.patch.object(db, "vpatch_state", return_value=state),
            mock.patch.object(db, "set_feature_remembered") as kept,
            mock.patch.object(
                db,
                "queue_job",
                side_effect=lambda _c, **asked: SimpleNamespace(id=1, request_id=None, **asked),
            ),
            mock.patch.object(db, "record_audit_event"),
        ):
            answer = settings_apply.apply_patching(
                object(), self.asked(text), actor="t", wanted=wanted, queued=queued
            )
        return answer, queued, [call.kwargs["remembered"] for call in kept.call_args_list]

    def test_another_interval_is_every_source_s_and_applied(self) -> None:
        both = self.listed(("cves", URL, 4), ("wordpress", self.MIRROR, 12))
        answer, queued, kept = self.run_with("{every_hours: 8}", sources=both)

        wanted = self.listed(("cves", URL, 8), ("wordpress", self.MIRROR, 8))
        self.assertEqual(
            answer,
            {
                "every_hours": 8,
                "sources": {
                    "cves": {"url": URL, "every_hours": 8},
                    "wordpress": {"url": self.MIRROR, "every_hours": 8},
                },
                "applied_again": False,
                "accepted": None,
            },
        )
        self.assertEqual(
            [job.payload for job in queued],
            [{"enabled": True, "every_hours": 8, "sources": wanted}],
        )
        self.assertEqual(kept, [{"every_hours": 8, "sources": wanted, "other": 1}])

    def test_the_sources_are_the_whole_list(self) -> None:
        text = "{every_hours: 8, sources: {wordpress: {url: 'https://hub.example.com'}, cves: }}"
        _answer, queued, _kept = self.run_with(text)
        self.assertEqual(
            queued[0].payload["sources"],
            self.listed(("cves", URL, 8), ("wordpress", self.MIRROR, 8)),
        )
        both = self.listed(("cves", URL, 4), ("wordpress", URL, 4))
        _answer, queued, _kept = self.run_with("{sources: {cves: {every_hours: 4}}}", sources=both)
        self.assertEqual(queued[0].payload["sources"], both[:1])

    def test_what_is_not_a_list_of_sources_is_refused(self) -> None:
        for text in (
            "{}",
            "{every_hours: 5}",
            "{enabled: true}",
            "{every_hours: 4, sources: {}}",
            "{every_hours: 4, sources: [cves]}",
            "{every_hours: 4, sources: {joomla: {}}}",
            "{every_hours: 4, sources: {cves: {name: x}}}",
            "{every_hours: 4, sources: {cves: {url: 'http://hub.example.com/'}}}",
            "{sources: {cves: {}}}",
        ):
            with self.subTest(text=text), self.assertRaises(settings_apply.ApplyError):
                self.asked(text)

    def test_what_show_says_is_the_file_that_changes_nothing(self) -> None:
        both = self.listed(("cves", URL, 4), ("wordpress", self.MIRROR, 12))
        remembered = {"every_hours": 4, "sources": both}
        row = db.FeatureSwitch("virtual_patching", True, remembered, self.NOW, None)
        shown = settings_apply._shown(vpatch_form.sources(row))
        self.assertEqual(self.run_with(json.dumps(shown), sources=both), (None, [], []))

    def test_the_same_sources_change_nothing_while_the_manager_agrees(self) -> None:
        state = patching_state(seen_at=self.NOW)
        self.assertEqual(self.run_with("{every_hours: 4}", state=state), (None, [], []))

    def test_the_same_sources_are_applied_again_where_the_manager_differs(self) -> None:
        for state in (
            patching_state(enabled=False, seen_at=self.NOW),
            patching_state(patch_source(url=self.MIRROR), seen_at=self.NOW),
        ):
            answer, queued, _kept = self.run_with("{every_hours: 4}", state=state)
            self.assertIs(answer["applied_again"], True)
            self.assertEqual(len(queued), 1)

    def test_beside_a_flipped_switch_they_are_kept_for_the_switchs_own_job(self) -> None:
        """The queue takes one job at a time; the second one refused the whole file."""

        answer, queued, kept = self.run_with("{every_hours: 8}", wanted=False)

        self.assertEqual(answer["every_hours"], 8)
        self.assertEqual(queued, [])
        self.assertEqual([entry["every_hours"] for entry in kept], [8])

    def accept(self, state: Any, source: str | None = None) -> tuple[Any, dict[str, Any]]:
        with (
            mock.patch.object(db, "vpatch_state", return_value=state),
            mock.patch.object(
                db,
                "queue_job",
                side_effect=lambda _c, **asked: SimpleNamespace(id=1, request_id=None, **asked),
            ),
            mock.patch.object(db, "record_audit_event"),
        ):
            return settings_apply.accept_patches(object(), actor="t", source=source)

    def test_nothing_held_is_nothing_to_accept(self) -> None:
        held = patch_source(held_at=self.NOW, held_version="18.0", held_patches=9)
        for state, source in ((None, None), (patching_state(held), "wordpress")):
            with self.assertRaises(settings_apply.ApplyError) as raised:
                self.accept(state, source)
            self.assertEqual(raised.exception.code, "nothing_held")

    def test_the_one_held_is_accepted_and_with_two_the_source_is_named(self) -> None:
        held: dict[str, Any] = {"held_at": self.NOW, "held_version": "18.0", "held_patches": 9}
        job, answer = self.accept(patching_state(patch_source(), patch_source("wordpress", **held)))
        self.assertEqual(job.payload, {"accept": self.NOW.isoformat(), "source": "wordpress"})
        self.assertEqual(
            answer["accepted"], {"source": "wordpress", "version": "18.0", "patches": 9}
        )

        two = patching_state(patch_source(**held), patch_source("wordpress", **held))
        with self.assertRaises(settings_apply.ApplyError) as raised:
            self.accept(two)
        self.assertIn("name one with --source", str(raised.exception))
        self.assertEqual(self.accept(two, "cves")[1]["accepted"]["source"], "cves")


class TheRunThatSavedAndStopped(unittest.TestCase):
    """Review 26-10-30, E5: Verify failing after the commit is `partial`, with what was saved."""

    def test_a_failed_verify_after_the_commit_is_partial_and_names_what_was_saved(self) -> None:
        provider = SimpleNamespace(
            enabled=False,
            verified=False,
            issuer="https://idp.example.com",
            revision=3,
            client_secret_sealed=b"x",
            client_id="c",
            ca_pem=None,
        )
        commits: list[int] = []
        connection = mock.MagicMock()
        connection.__enter__.return_value = connection
        connection.commit.side_effect = lambda: commits.append(1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "settings.yaml")
            path.write_text(
                "status_access: [192.0.2.10]\n"
                "oidc:\n  enabled: true\n  interface_url: https://mgr.example.com\n"
            )
            path.chmod(0o600)
            out = io.StringIO()
            with (
                mock.patch("os.geteuid", return_value=0),
                mock.patch.object(
                    config, "load", return_value=SimpleNamespace(oidc_public_key=None)
                ),
                mock.patch.object(settings_tool, "load_environment"),
                mock.patch.object(settings_tool, "connect", return_value=connection),
                mock.patch.object(db, "status_access", return_value=[]),
                mock.patch.object(db, "set_status_access"),
                mock.patch.object(db, "record_audit_event"),
                mock.patch.object(db, "oidc_provider", return_value=provider),
                mock.patch.object(db, "record_oidc_verified", return_value=False),
                mock.patch.object(
                    settings_apply,
                    "verify_with_helper",
                    return_value=(False, [], "the provider refused the client"),
                ),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                code = settings_tool.main(["apply", str(path), "--json"])

        answer = assert_contract("haprion-settings-apply", out.getvalue())
        self.assertEqual((code, answer["outcome"]), (69, "partial"))
        self.assertEqual(answer["result"]["status_access"]["added"], ["192.0.2.10/32"])
        self.assertIn("did not pass Verify", answer["warnings"][0]["message"])
        self.assertTrue(commits)


class TheAnswer(unittest.TestCase):
    def test_it_has_the_shape_the_contract_holds(self) -> None:
        outcome = Outcome(
            status_access={"added": ["192.0.2.10/32"], "removed": []},
            features={"waf_engine": True},
            virtual_patching={
                "every_hours": 8,
                "sources": {
                    "cves": {"url": URL, "every_hours": 8},
                    "wordpress": {"url": "https://hub.example.com/crowdsec/", "every_hours": 12},
                },
                "applied_again": False,
                "accepted": None,
            },
            oidc={
                "fields": ["button_text"],
                "enabled": None,
                "sealing": "kept",
                "sessions_ended": 0,
            },
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tool_answer.done(
                settings_apply.OPERATION, settings_apply.summary(outcome, check=False)
            )
        self.assertEqual(code, 0)
        answer = assert_contract("haprion-settings-apply", out.getvalue())
        fixture = json.loads(FIXTURE.read_text())

        self.assertEqual(answer["result"], fixture["result"])
        self.assertEqual(answer["operation"], fixture["operation"])

    def test_a_kept_secret_alone_is_no_change(self) -> None:
        outcome = Outcome(oidc={"fields": [], "enabled": None, "sealing": "kept"})

        self.assertFalse(outcome.changed)


if __name__ == "__main__":
    unittest.main()
