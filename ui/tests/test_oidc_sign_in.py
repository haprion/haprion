"""Signing in through the provider, and out again (Fas 13 part 4, O5; B195-B199).

Held here: the button appears only while sign-in through the provider is on;
while it is on a password signs in a break-glass account only, refused exactly
as a wrong password is; a sign-in is bound to the browser that started it and
used once; the role comes from the groups at every sign-in, and neither group
is a refusal; an account is found by the provider identity, made at the
first sign-in (B297), and never taken over by name; Test sign-in makes no session; signing out at the provider when
chosen; an account the provider owns has no password to change here.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import psycopg
from fastapi.testclient import TestClient

from haprion_ui import auth, db, oidc_web
from haprion_ui.accounts import SIGN_IN_FAILED
from haprion_ui.db import Account
from tests.test_login import PASSWORD, LoginTestCase, configuration
from tests.test_settings_oidc import ISSUER, provider

DISCOVERED = {
    "issuer": ISSUER,
    "authorization_endpoint": "https://id.example.com/application/o/authorize/",
    "token_endpoint": "https://id.example.com/application/o/token/",
    "jwks_uri": "https://id.example.com/application/o/manager/jwks/",
    "userinfo_endpoint": None,
    "end_session_endpoint": "https://id.example.com/application/o/manager/end-session/",
    "auth_methods": ["client_secret_basic"],
    "algorithms": ["RS256"],
}


class SigningInThroughTheProvider(LoginTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.account = replace(self.account, break_glass=True)
        self.provider = provider(
            enabled=True,
            issuer=ISSUER,
            client_id="haprion",
            client_secret_sealed=b"x",
            key_id="0123456789abcdef",
            admin_group="haproxy-admins",
            reader_group="haproxy-readers",
            button_text="Sign in with authentik",
            revision=2,
            verified_revision=2,
        )
        self.started: list[dict[str, Any]] = []
        self.pending: dict[str, db.OidcLogin] = {}
        self.exchanged: dict[str, Any] = {
            "issuer": ISSUER,
            "subject": "sub-1",
            "username": "alice",
            "groups": ["haproxy-admins"],
            "id_token": "header.payload.signature",
            "userinfo": "userinfo used",
        }
        self.by_identity: dict[tuple[str, str], Account] = {}
        self.identity_reads: list[bool] = []
        self.created: list[dict[str, Any]] = []
        self.roles: list[tuple[int, str]] = []
        self.audit_details: list[tuple[str, dict[str, Any]]] = []

        def start(_c: object, **fields: Any) -> None:
            self.started.append(fields)
            self.pending[fields["state"]] = db.OidcLogin(
                nonce=fields["nonce"],
                verifier=fields["verifier"],
                mode=fields["mode"],
                pre_session_hash=fields["pre_session_hash"],
            )

        def use(_c: object, *, state: str, **_: Any) -> db.OidcLogin | None:
            return self.pending.pop(state, None)

        def ask(action: str, _provider: db.OidcProvider, **fields: Any) -> dict[str, Any]:
            self.asked = (action, fields)
            return DISCOVERED if action == "discover" else self.exchanged

        def create(_c: object, **fields: Any) -> bool:
            self.created.append(fields)
            account = Account(
                id=7,
                username=fields["username"],
                role=fields["role"],
                disabled=False,
                password_hash=None,
                source="oidc",
                oidc_issuer=fields["issuer"],
            )
            self.by_identity[(fields["issuer"], fields["subject"])] = account
            self.account = account
            return True

        def audit(_c: object, *, action: str, detail: Any = None, **_: Any) -> None:
            self.audit.append(action)
            self.audit_details.append((action, dict(detail or {})))

        for patch in (
            mock.patch("haprion_ui.db.start_oidc_login", side_effect=start),
            mock.patch("haprion_ui.db.use_oidc_login", side_effect=use),
            mock.patch("haprion_ui.oidc_web.ask", side_effect=ask),
            mock.patch(
                "haprion_ui.db.account_by_oidc",
                side_effect=self._by_identity,
            ),
            mock.patch("haprion_ui.db.create_oidc_account", side_effect=create),
            mock.patch(
                "haprion_ui.db.set_role",
                side_effect=lambda _c, *, user_id, role: self.roles.append((user_id, role)),
            ),
            mock.patch("haprion_ui.db.record_audit_event", side_effect=audit),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def _by_identity(
        self, _c: object, *, issuer: str, subject: str, share_lock: bool = False
    ) -> Account | None:
        self.identity_reads.append(share_lock)
        return self.by_identity.get((issuer, subject))

    def go(self, client: TestClient) -> str:
        """Press the button; answer the state the provider was sent."""

        client.get("/login")
        response = client.get("/login/oidc", follow_redirects=False)
        self.assertEqual(response.status_code, 303, response.text)
        query = parse_qs(urlsplit(response.headers["location"]).query)
        return str(query["state"][0])

    def back(self, client: TestClient, state: str, **extra: str) -> Any:
        return client.get(
            "/login/oidc/callback",
            params={"state": state, "code": "code-1", **extra},
            follow_redirects=False,
        )

    # - the page ------------------------------------------------------------

    def test_the_button_is_there_only_while_it_is_on(self) -> None:
        client = self.client()
        self.assertIn('href="/login/oidc">Sign in with authentik</a>', client.get("/login").text)
        self.provider = replace(self.provider, enabled=False)
        self.assertNotIn("/login/oidc", client.get("/login").text)

    def test_while_on_a_password_signs_in_a_break_glass_account_only(self) -> None:
        self.account = replace(self.account, break_glass=False)
        response = self.sign_in(self.client())
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.attempts[-1][2], False)

        self.provider = replace(self.provider, local_login="all")
        self.assertEqual(self.sign_in(self.client()).status_code, 303)

        self.provider = replace(self.provider, local_login="break_glass_only")
        self.account = replace(self.account, break_glass=True)
        self.assertEqual(self.sign_in(self.client()).status_code, 303)

    def test_a_sign_in_in_flight_when_the_rule_turns_on_makes_no_session(self) -> None:
        #
        # Review 26-10-30, R1: the provider is read before the hash and flips
        # while it runs; the session is made only under the rule read last,
        # holding the row (B402).
        #
        self.account = replace(self.account, break_glass=False)
        self.provider_after_first = self.provider
        self.provider = replace(self.provider, enabled=False)
        response = self.sign_in(self.client())
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.sessions, {})
        self.assertIn(True, self.provider_reads)

    def test_a_provider_sign_in_in_flight_when_sign_in_turns_off_makes_no_session(self) -> None:
        #
        # Review 26-11-05, A01: the provider is read before the code exchange
        # and turned off while it ran. The account step reads it again under a
        # share lock, so it meets the off rule, or the off waits for it.
        #
        client = self.client()
        state = self.go(client)
        self.provider_after_first = replace(self.provider, enabled=False)
        response = self.back(client, state)
        self.assertEqual(response.status_code, 401, response.text)
        self.assertIn("off", response.text)
        self.assertEqual(self.sessions, {})
        self.assertEqual(self.created, [])
        self.assertIn(True, self.provider_reads)
        self.assertEqual(self.audit_details[-1][1]["reason"], "oidc_off")

    def test_the_account_step_reads_the_account_under_a_share_lock(self) -> None:
        client = self.client()
        state = self.go(client)
        self.back(client, state)
        self.assertIn(True, self.identity_reads)

    def test_a_provider_sign_in_in_flight_when_the_settings_change_makes_no_session(self) -> None:
        client = self.client()
        state = self.go(client)
        self.provider_after_first = replace(self.provider, revision=self.provider.revision + 1)
        response = self.back(client, state)
        self.assertEqual(response.status_code, 401, response.text)
        self.assertIn("sign-in settings changed", response.text)
        self.assertEqual(self.sessions, {})
        self.assertEqual(self.created, [])
        self.assertEqual(self.audit_details[-1][1]["reason"], "oidc_changed")

    def test_held_back_reads_exactly_as_a_wrong_password(self) -> None:
        self.account = replace(self.account, break_glass=False)
        held = self.sign_in(self.client())
        wrong = self.sign_in(self.client(), password="not the password")
        self.assertEqual((held.status_code, wrong.status_code), (401, 401))
        self.assertIn(SIGN_IN_FAILED, held.text)
        self.assertIn(SIGN_IN_FAILED, wrong.text)

    # - the round trip ------------------------------------------------------

    def test_the_button_sends_the_browser_with_pkce_state_and_nonce(self) -> None:
        client = self.client()
        client.get("/login")
        response = client.get("/login/oidc", follow_redirects=False)
        location = urlsplit(response.headers["location"])
        query = parse_qs(location.query)

        self.assertEqual(location.path, "/application/o/authorize/")
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["redirect_uri"], ["https://manager.example.com/login/oidc/callback"])
        started = self.started[-1]
        self.assertEqual(query["state"], [started["state"]])
        self.assertEqual(query["nonce"], [started["nonce"]])
        self.assertEqual(started["mode"], "sign_in")
        self.assertEqual(
            started["pre_session_hash"], auth.token_hash(client.cookies[auth.PRE_SESSION_COOKIE])
        )

    def test_the_button_never_sends_the_browsers_own_cookie_back(self) -> None:
        client = self.client()
        client.cookies.set(auth.PRE_SESSION_COOKIE, "planted", path="/login")
        response = client.get("/login/oidc", follow_redirects=False)

        self.assertEqual(response.status_code, 303)
        self.assertNotIn("planted", response.headers["set-cookie"])
        self.assertNotEqual(self.started[-1]["pre_session_hash"], auth.token_hash("planted"))

    def test_a_first_sign_in_creates_the_account_and_a_session(self) -> None:
        client = self.client()
        response = self.back(client, self.go(client))

        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(
            self.created[-1],
            {"username": "alice", "role": "admin", "issuer": ISSUER, "subject": "sub-1"},
        )
        self.assertEqual(len(self.sessions), 1)
        self.assertIsNone(next(iter(self.id_tokens.values())))
        action, detail = self.audit_details[-1]
        self.assertEqual((action, detail["via"], detail["role"]), ("login", "oidc", "admin"))
        self.assertEqual((self.attempts[-1][0], self.attempts[-1][2]), ("alice", True))

    def test_a_session_through_the_provider_ends_at_its_own_cap(self) -> None:
        # B203: ten hours, not the local accounts' 168, whatever the activity.
        before = datetime.now(UTC)
        client = self.client()
        self.back(client, self.go(client))
        (session,) = self.sessions.values()
        self.assertLessEqual(session.expires_at - before, timedelta(hours=10, seconds=5))
        self.assertGreaterEqual(session.expires_at - before, timedelta(hours=10))

    def test_the_answer_must_come_back_to_the_browser_that_asked(self) -> None:
        state = self.go(self.client())
        other = self.client()
        other.get("/login")
        response = self.back(other, state)
        self.assertEqual(response.status_code, 401)
        self.assertIn("started in another browser", response.text)
        self.assertEqual(self.sessions, {})

    def test_a_state_is_used_once(self) -> None:
        client = self.client()
        state = self.go(client)
        self.back(client, state)
        client.cookies.clear()
        client.get("/login")
        again = self.back(client, state)
        self.assertEqual(again.status_code, 401)
        self.assertIn("expired or was already used", again.text)

    def test_a_state_with_a_nul_is_an_expired_sign_in(self) -> None:
        """Review 26-10-30, E4: PostgreSQL text holds no NUL, and it was a 500."""

        client = self.client()
        client.get("/login")
        with mock.patch(
            "haprion_ui.db.use_oidc_login",
            side_effect=psycopg.errors.DataError("PostgreSQL text fields cannot contain NUL"),
        ) as used:
            response = self.back(client, "stat\x00e")
        used.assert_not_called()
        self.assertEqual(response.status_code, 401)
        self.assertIn("expired or was already used", response.text)

    def test_the_provider_s_no_is_its_own_sentence(self) -> None:
        client = self.client()
        response = self.back(
            client, self.go(client), error="access_denied", error_description="User denied"
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn("The provider did not sign you in: User denied", response.text)

    def test_a_name_the_users_page_could_not_open_never_becomes_an_account(self) -> None:
        # Review 26-11-05, A04.
        self.exchanged["username"] = "corp/jane"
        client = self.client()
        response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.created, [])
        self.assertEqual(self.audit_details[-1][1]["reason"], "unfit_name")

    def test_neither_group_is_a_refusal(self) -> None:
        self.exchanged["groups"] = ["somebody-else"]
        client = self.client()
        response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertIn("neither group", response.text)
        self.assertEqual(self.created, [])
        self.assertEqual(self.audit_details[-1][1]["reason"], "no_group")

    def test_a_reader_group_gives_reader(self) -> None:
        self.exchanged["groups"] = ["haproxy-readers"]
        client = self.client()
        self.back(client, self.go(client))
        self.assertEqual(self.created[-1]["role"], "reader")

    def test_a_local_account_of_the_same_name_is_never_taken_over(self) -> None:
        self.exchanged["username"] = "operator"
        client = self.client()
        response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertIn("An account named operator already exists here.", response.text)
        self.assertEqual(self.created, [])

    def test_a_name_a_version_could_not_record_never_becomes_an_account(self) -> None:
        # Review 2026-09-29 F1: the sign-in says so, instead of every publish
        # failing later with a sentence that does not name the cause.
        self.exchanged["username"] = "ada\u00a0admin"
        client = self.client()
        response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertIn("The name the provider sent cannot be an account name here.", response.text)
        self.assertEqual((self.created, self.sessions), ([], {}))

    def test_an_account_from_another_issuer_is_named_as_that(self) -> None:
        # The issuer changed - another provider, or the application renamed -
        # since this account first signed in (review 2026-09-28 F5).
        bound_elsewhere = Account(
            id=9,
            username="alice",
            role="admin",
            disabled=False,
            password_hash=None,
            source="oidc",
            oidc_issuer="https://old.example.com/",
        )
        with mock.patch(
            "haprion_ui.db.account_by_username",
            side_effect=lambda _c, name: bound_elsewhere if name == "alice" else None,
        ):
            client = self.client()
            response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertIn("belongs to another provider&#39;s sign-in", response.text)
        self.assertEqual(self.created, [])
        self.assertEqual(self.audit_details[-1][1]["reason"], "other_issuer")

    def test_an_unbound_provider_account_of_the_same_name_is_not_taken_over(self) -> None:
        """One a UI from before B297 prepared, and nobody signed in as since."""

        prepared = Account(
            id=5, username="alice", role="reader", disabled=False, password_hash=None, source="oidc"
        )
        with mock.patch(
            "haprion_ui.db.account_by_username",
            side_effect=lambda _c, username: prepared if username == "alice" else None,
        ):
            client = self.client()
            response = self.back(client, self.go(client))

        self.assertEqual(response.status_code, 401)
        self.assertIn("An account named alice already exists here.", response.text)
        self.assertEqual(self.created, [])

    def test_the_role_follows_the_groups_at_every_sign_in(self) -> None:
        self.by_identity[(ISSUER, "sub-1")] = Account(
            id=9, username="alice", role="admin", disabled=False, password_hash=None, source="oidc"
        )
        self.account = self.by_identity[(ISSUER, "sub-1")]
        self.exchanged["groups"] = ["haproxy-readers"]
        client = self.client()
        self.back(client, self.go(client))
        self.assertEqual(self.roles, [(9, "reader")])
        self.assertIn("role_changed", self.audit)

    def test_a_disabled_account_is_refused(self) -> None:
        self.by_identity[(ISSUER, "sub-1")] = Account(
            id=9, username="alice", role="admin", disabled=True, password_hash=None, source="oidc"
        )
        client = self.client()
        response = self.back(client, self.go(client))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.sessions, {})

    # - out again -----------------------------------------------------------

    def test_provider_sign_out_sends_the_browser_to_the_provider(self) -> None:
        self.provider = replace(self.provider, logout_mode="provider")
        client = self.client()
        self.back(client, self.go(client))
        self.assertEqual(next(iter(self.id_tokens.values())), "header.payload.signature")

        token = client.cookies[auth.SESSION_COOKIE]
        response = client.post(
            "/logout", data={auth.CSRF_FIELD: auth.csrf_token(token)}, follow_redirects=False
        )
        location = urlsplit(response.headers["location"])
        query = parse_qs(location.query)
        self.assertEqual(location.path, "/application/o/manager/end-session/")
        self.assertEqual(query["id_token_hint"], ["header.payload.signature"])
        self.assertEqual(query["post_logout_redirect_uri"], ["https://manager.example.com/login"])
        self.assertEqual(self.sessions, {})

    def test_a_session_already_ended_sends_nothing_to_the_provider(self) -> None:
        """Review 26-12-23, R33: its token may be from the provider before this one."""

        self.provider = replace(self.provider, logout_mode="provider")
        client = self.client()
        self.back(client, self.go(client))
        token = client.cookies[auth.SESSION_COOKIE]
        ((digest, session),) = self.sessions.items()
        self.sessions[digest] = replace(session, revoked_at=session.created_at)
        response = client.post(
            "/logout", data={auth.CSRF_FIELD: auth.csrf_token(token)}, follow_redirects=False
        )
        self.assertEqual(response.headers["location"], "/login")

    def test_a_token_too_long_to_keep_does_not_stop_the_sign_in(self) -> None:
        """Review 26-12-23, R34: the row refused it, and the sign-in answered 500."""

        self.provider = replace(self.provider, logout_mode="provider")
        self.exchanged = {**self.exchanged, "id_token": "x" * 16385}
        client = self.client()
        self.back(client, self.go(client))
        self.assertEqual(list(self.id_tokens.values()), [None])
        self.assertEqual(len(self.sessions), 1)

    def test_app_sign_out_stays_here(self) -> None:
        client = self.client()
        self.back(client, self.go(client))
        token = client.cookies[auth.SESSION_COOKIE]
        response = client.post(
            "/logout", data={auth.CSRF_FIELD: auth.csrf_token(token)}, follow_redirects=False
        )
        self.assertEqual(response.headers["location"], "/login")

    def test_a_provider_account_has_no_password_to_change(self) -> None:
        client = self.client()
        self.back(client, self.go(client))
        page = client.get("/").text
        self.assertNotIn('href="/account/password"', page)
        self.assertEqual(client.get("/account/password").status_code, 404)

    def test_an_unreachable_provider_is_a_sentence_on_the_login_page(self) -> None:
        client = self.client()
        with mock.patch(
            "haprion_ui.oidc_web.ask",
            side_effect=oidc_web.OidcUnavailable("The OIDC helper is not installed here."),
        ):
            response = client.get("/login/oidc", follow_redirects=False)

        self.assertIn(
            "Sign-in through the provider is not available: The OIDC helper is not installed here.",
            response.text,
        )
        self.assertEqual(self.started, [])

    # - Test sign-in --------------------------------------------------------

    def test_test_sign_in_against_an_unreachable_provider_is_a_sentence(self) -> None:
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client, password=PASSWORD)
        token = client.cookies[auth.SESSION_COOKIE]
        with mock.patch(
            "haprion_ui.oidc_web.ask",
            side_effect=oidc_web.OidcRefused("bad_input", "No issuer is set."),
        ):
            response = client.post(
                "/settings/oidc",
                data={auth.CSRF_FIELD: auth.csrf_token(token), "action": "test"},
                follow_redirects=False,
            )

        self.assertEqual(response.status_code, 409)
        self.assertIn(
            "Sign-in through the provider is not available: No issuer is set.", response.text
        )
        self.assertEqual(self.started, [])

    def test_test_sign_in_shows_what_came_back_and_makes_no_session(self) -> None:
        self.exchanged["claims"] = {"sub": "sub-1", "groups": ["haproxy-admins"]}
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client, password=PASSWORD)
        token = client.cookies[auth.SESSION_COOKIE]
        started = client.post(
            "/settings/oidc",
            data={auth.CSRF_FIELD: auth.csrf_token(token), "action": "test"},
            follow_redirects=False,
        )
        self.assertEqual(started.status_code, 303, started.text)
        self.assertEqual(self.started[-1]["mode"], "test")
        self.assertEqual(self.started[-1]["pre_session_hash"], auth.token_hash(token))
        state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]
        sessions_before = dict(self.sessions)

        page = self.back(client, state)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn("alice would sign in as admin.", page.text)
        self.assertIn("&#34;groups&#34;", page.text)
        self.assertEqual(self.asked[1]["claims"], True)
        self.assertEqual(self.sessions, sessions_before)
        self.assertEqual(self.created, [])

    def test_test_sign_in_says_so_when_a_local_account_holds_the_name(self) -> None:
        # The real sign-in refuses this name (above); the test said "would sign
        # in as admin" for it until 2026-09-28.
        self.exchanged["username"] = "operator"
        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client, password=PASSWORD)
        token = client.cookies[auth.SESSION_COOKIE]
        started = client.post(
            "/settings/oidc",
            data={auth.CSRF_FIELD: auth.csrf_token(token), "action": "test"},
            follow_redirects=False,
        )
        state = parse_qs(urlsplit(started.headers["location"]).query)["state"][0]

        page = self.back(client, state)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertIn(
            "operator would be refused: An account named operator already exists here.",
            page.text,
        )
        self.assertNotIn("would sign in as", page.text)
        self.assertEqual(self.created, [])

    def test_an_account_for_the_provider_is_not_made_here(self) -> None:
        """Accounts through the provider come from its groups alone (B297)."""

        client = self.client(replace(configuration(), management_writes=True))
        self.sign_in(client, password=PASSWORD)
        token = client.cookies[auth.SESSION_COOKIE]
        self.assertNotIn("provider_account", client.get("/settings/new-user").text)
        response = client.post(
            "/settings/new-user",
            data={
                auth.CSRF_FIELD: auth.csrf_token(token),
                "username": "bob",
                "role": "reader",
                "provider_account": "on",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(self.created, [])
