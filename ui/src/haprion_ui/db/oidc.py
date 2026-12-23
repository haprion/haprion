"""The OIDC provider and signing in through it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import psycopg
from psycopg import Connection
from psycopg.rows import class_row

from haprion_ui.db.accounts import Account, end_locked_out_sessions, end_sessions_where
from haprion_ui.db.core import savepoint


@dataclass(frozen=True, slots=True)
class OidcProvider:
    """The one OpenID Connect provider row (0041, B197-B199)."""

    enabled: bool
    issuer: str | None
    client_id: str | None
    client_secret_sealed: bytes | None
    key_id: str | None
    auth_method: str
    scopes: str
    username_claim: str
    groups_claim: str
    admin_group: str | None
    reader_group: str | None
    button_text: str
    prompt_login: bool
    logout_mode: str
    local_login: str
    ca_pem: str | None
    revision: int
    verified_revision: int | None
    updated_at: datetime
    updated_by: str | None

    @property
    def verified(self) -> bool:
        return self.verified_revision == self.revision


_OIDC_COLUMNS = (
    "enabled, issuer, client_id, client_secret_sealed, key_id, auth_method, scopes, "
    "username_claim, groups_claim, admin_group, reader_group, button_text, "
    "prompt_login, logout_mode, local_login, ca_pem, revision, verified_revision, "
    "updated_at, updated_by"
)


#
# What the settings page writes. `enabled`, `verified_revision` and the
# bookkeeping are written by their own functions; `revision` by the trigger.
#
OIDC_SETTINGS = (
    "issuer",
    "client_id",
    "client_secret_sealed",
    "key_id",
    "auth_method",
    "scopes",
    "username_claim",
    "groups_claim",
    "admin_group",
    "reader_group",
    "button_text",
    "prompt_login",
    "logout_mode",
    "local_login",
    "ca_pem",
)


def oidc_provider(connection: Connection[Any], *, share_lock: bool = False) -> OidcProvider | None:
    """The provider row, or None before 0041. `share_lock` holds the row until
    the transaction ends, so a change to it (which updates the row) waits for a
    sign-in that read the old rule, or is seen by one that reads after: no
    session is made against a rule the change has already ended sessions
    under (B402)."""

    lock = " for share" if share_lock else ""
    with connection.cursor(row_factory=class_row(OidcProvider)) as cursor:
        cursor.execute(f"select {_OIDC_COLUMNS} from oidc_provider{lock}")  # noqa: S608 - constants
        return cursor.fetchone()


class ProviderRefused(Exception):
    """The database refused a change to the provider, as a sentence."""


def save_oidc_provider(
    connection: Connection[Any],
    *,
    settings: Mapping[str, Any],
    actor: str,
    verified: bool = False,
    keep: bytes = b"",
    revision: int | None = None,
) -> int:
    """Write the settings, if they are still at `revision` when it is given: what
    was verified is these settings on top of that one (review 26-12-23, R31).

    `verified` records, in the same statement, that the
    new settings passed Verify - which is how settings are changed while
    sign-in through the provider is on, since it may only be on at a verified
    revision. The trigger raises the revision, so `revision + 1` is the one
    this statement makes.

    Choosing the rule *break-glass accounts only* while sign-in through the
    provider is on ends the live sessions of the local accounts it turns away,
    and a new issuer ends those of the accounts the old one signed in, in the
    same transaction; the answer is how many. `keep` is the session of the
    admin who saved, spared by the first only: an admin the old issuer signed
    in cannot sign in again, so a new issuer ends that session too.
    """

    unknown = set(settings) - set(OIDC_SETTINGS)
    if unknown:
        raise ValueError(f"not provider settings: {sorted(unknown)}")
    assignments = ", ".join(f"{name} = %({name})s" for name in settings)
    verification = ", verified_revision = revision + 1" if verified else ""
    try:
        with savepoint(connection), connection.cursor() as cursor:
            cursor.execute(
                f"update oidc_provider set {assignments}{verification}, "  # noqa: S608 - names from OIDC_SETTINGS
                "updated_by = %(actor)s "
                " where %(revision)s::integer is null or revision = %(revision)s",
                {**settings, "actor": actor, "revision": revision},
            )
            if cursor.rowcount == 0:
                raise ProviderRefused(
                    "The settings were changed by someone else in the meantime. Nothing was saved."
                )
            ended = 0
            if "issuer" in settings:
                #
                # While on, the old issuer's accounts cannot sign in again
                # (`other_issuer`), so their sessions end now, the saving
                # admin's own included if it was made that way (A05, AA03, B402).
                #
                ended += end_sessions_where(
                    cursor,
                    "u.source = 'oidc' and (select enabled from oidc_provider) "
                    "and u.oidc_issuer is distinct from (select issuer from oidc_provider)",
                )
            if "local_login" in settings:
                ended += end_locked_out_sessions(connection, keep=keep)
            return ended
    except psycopg.errors.CheckViolation as error:
        raise ProviderRefused(
            "Sign-in through the provider is on; these settings did not pass Verify."
        ) from error


def record_oidc_verified(connection: Connection[Any], *, revision: int) -> bool:
    """Record that Verify passed at `revision`, if the settings are still that one."""

    with connection.cursor() as cursor:
        cursor.execute(
            "update oidc_provider set verified_revision = %(revision)s "
            " where revision = %(revision)s",
            {"revision": revision},
        )
        return cursor.rowcount == 1


def set_oidc_enabled(
    connection: Connection[Any], *, enabled: bool, actor: str, keep: bytes = b""
) -> int:
    """Turn sign-in through the provider on or off. The database refuses on
    unless the settings are complete and verified and a break-glass admin is
    active; each refusal comes back as its sentence.

    Off also ends every live session of an account the provider signs in, in
    the same statement's transaction, and returns how many: those sessions
    lived on for up to `oidc_absolute_hours` after the provider was turned off
    (review 26-10-24, 09-05). Local and break-glass accounts keep theirs.

    On, with the rule *break-glass accounts only*, ends the live sessions of
    the local accounts that rule turns away, the same way, and returns how
    many; `keep` is the session of the admin who turned it on, which stays.
    """

    try:
        with savepoint(connection), connection.cursor() as cursor:
            cursor.execute(
                "update oidc_provider set enabled = %(enabled)s, updated_by = %(actor)s",
                {"enabled": enabled, "actor": actor},
            )
            if enabled:
                return end_locked_out_sessions(connection, keep=keep)
            return end_sessions_where(cursor, "u.source = 'oidc'")
    except psycopg.errors.CheckViolation as error:
        if "break-glass" in (error.diag.message_primary or ""):
            raise ProviderRefused(
                "Mark an active admin as break-glass first: sign-in through the provider "
                "needs one that signs in with a password."
            ) from error
        raise ProviderRefused(
            "Verify the settings first: sign-in through the provider turns on only with "
            "settings that passed Verify."
        ) from error


def account_by_oidc(
    connection: Connection[Any], *, issuer: str, subject: str, share_lock: bool = False
) -> Account | None:
    """The account bound to this provider identity (B199: bound to `sub`, not the name).
    `share_lock` holds the row to the end of the transaction, as for
    `account_by_username`, but as `for no key update`: the sign-in may change
    the role next, and two sign-ins of one account each holding a shared lock
    would wait for the other's to go (AA04). This one lock still makes the
    second wait, and a session's own key-share lock passes it."""

    lock = " for no key update" if share_lock else ""
    with connection.cursor(row_factory=class_row(Account)) as cursor:
        cursor.execute(
            "select id, username, role, disabled, password_hash, source, break_glass, oidc_issuer "  # noqa: S608 - constant
            f"  from app_user where oidc_issuer = %(issuer)s and oidc_subject = %(subject)s{lock}",
            {"issuer": issuer, "subject": subject},
        )
        return cursor.fetchone()


def create_oidc_account(
    connection: Connection[Any],
    *,
    username: str,
    role: str,
    issuer: str,
    subject: str,
) -> bool:
    """A provider's account, made at its first sign-in: no password, bound to the
    identity that signed in (B297). False when the name or the identity is taken."""

    try:
        with savepoint(connection), connection.cursor() as cursor:
            cursor.execute(
                "insert into app_user (username, role, source, oidc_issuer, oidc_subject) "
                "values (%(username)s, %(role)s, 'oidc', %(issuer)s, %(subject)s) "
                "on conflict do nothing returning id",
                {"username": username, "role": role, "issuer": issuer, "subject": subject},
            )
            return cursor.fetchone() is not None
    except psycopg.errors.UniqueViolation:
        return False


@dataclass(frozen=True, slots=True)
class OidcLogin:
    nonce: str
    verifier: str
    mode: str
    pre_session_hash: bytes


def start_oidc_login(
    connection: Connection[Any],
    *,
    state: str,
    nonce: str,
    verifier: str,
    mode: str,
    pre_session_hash: bytes,
) -> None:
    with connection.cursor() as cursor:
        cursor.execute(
            "insert into oidc_login (state, nonce, verifier, mode, pre_session_hash) "
            "values (%(state)s, %(nonce)s, %(verifier)s, %(mode)s, %(pre)s)",
            {
                "state": state,
                "nonce": nonce,
                "verifier": verifier,
                "mode": mode,
                "pre": pre_session_hash,
            },
        )


def use_oidc_login(
    connection: Connection[Any], *, state: str, max_age_minutes: int = 10
) -> OidcLogin | None:
    """The sign-in `state` names, once: used here, so a second answer finds nothing."""

    with connection.cursor(row_factory=class_row(OidcLogin)) as cursor:
        cursor.execute(
            "update oidc_login set used_at = statement_timestamp() "
            " where state = %(state)s and used_at is null "
            "   and created_at > statement_timestamp() - make_interval(mins => %(age)s) "
            "returning nonce, verifier, mode, pre_session_hash",
            {"state": state, "age": max_age_minutes},
        )
        return cursor.fetchone()


def session_id_token(connection: Connection[Any], token_hash: bytes) -> str | None:
    """The provider's id_token a session kept for signing out there, if any."""

    with connection.cursor() as cursor:
        cursor.execute("select id_token from app_session where token_hash = %s", (token_hash,))
        row = cursor.fetchone()
    return None if row is None else row[0]
