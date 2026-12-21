"""The largest export an installation can make is a file its own apply command reads (review 26-12-01, E1).

`haprion-export` writes path lists, accounts, settings and profiles in the
formats their apply commands take. A full set of path lists was 8 MiB and
`haprion-path-lists apply` stopped at 1 MiB, so a backup taken with the export
had to be split by hand. Each file is built here at the most its stored rows
may hold, written by the export's own serialiser and held to its reader's
limit; the path lists are read back whole.
"""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import path_lists
from haprion.proxy_model import MAX_DENIED_PATH, MAX_DENIED_PATHS

from haprion_ui import (
    account_apply,
    attention,
    db,
    export_tool,
    path_list_apply,
    path_list_form,
    profile_apply,
    settings_apply,
)

#
# Four bytes in UTF-8, so a description or name of these is as many bytes as
# its characters can be.
#
WIDE = "\U0001f512"
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def full_path_lists(match: str = "prefix") -> list[db.PathList]:
    rows = []
    for number in range(path_lists.MAX_LISTS):
        name = f"l{number:02d}-" + "x" * 40
        paths = [
            f"/{number:02d}{index:04d}".ljust(MAX_DENIED_PATH, "a")
            if match == "prefix"
            else chr(0x10000 + index) * MAX_DENIED_PATH
            for index in range(MAX_DENIED_PATHS)
        ]
        rows.append(
            db.PathList(
                name=name[:40],
                match=match,
                description=WIDE * path_lists.DESCRIPTION_MAX,
                paths=paths,
                revision=1,
                created_at=NOW,
                updated_at=NOW,
                updated_by="admin",
            )
        )
    return rows


class TheLargestExportIsReadBack(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def write(self, text: str) -> Path:
        path = self.directory / "file.yaml"
        path.write_text(text, encoding="utf-8")
        path.chmod(0o600)
        return path

    def test_every_path_list_full_is_read_back_as_it_was_written(self) -> None:
        for match in ("contains", "prefix"):
            with self.subTest(match=match):
                self.check_export(match)

    def check_export(self, match: str) -> None:
        rows = full_path_lists(match)
        with mock.patch("haprion_ui.db.path_lists", return_value=rows):
            text = export_tool._yaml(path_list_apply.document(object()))
        size = len(text.encode("utf-8"))
        self.assertLessEqual(size, path_list_apply.MAX_FILE_BYTES)
        found = path_list_apply.read_file(self.write(text))
        self.assertEqual(
            [(item.name, item.description, item.match, item.paths) for item in found],
            [(row.name, row.description, row.match, tuple(row.paths)) for row in rows],
        )

        change = path_list_apply.plan(found, {}, {}, prune=False).changes[0]
        with (
            mock.patch.object(db, "path_list", return_value=None),
            mock.patch.object(db, "save_path_list", return_value=rows[0]) as save,
            mock.patch.object(path_list_form, "_queue"),
        ):
            path_list_apply._queue(object(), change, actor="admin")
            self.assertEqual(save.call_args.kwargs["paths"], found[0].paths)
            self.assertEqual(save.call_args.kwargs["match"], match)

    def test_a_file_past_the_limit_is_still_refused(self) -> None:
        path = self.write("path_lists: []\n" + "#" * path_list_apply.MAX_FILE_BYTES + "\n")
        with self.assertRaisesRegex(path_list_apply.ApplyError, "larger than"):
            path_list_apply.read_file(path)

    def test_every_account_at_its_longest_fits_the_accounts_file(self) -> None:
        rows = [
            mock.Mock(
                username=(f"{number:03d}" + WIDE * 64)[:64],
                role="operator",
                break_glass=True,
                disabled=True,
                source="local",
            )
            for number in range(account_apply.MAX_ACCOUNTS)
        ]
        with mock.patch.object(account_apply, "stored_accounts", return_value=rows):
            text = export_tool._yaml(account_apply.document(object()))
        self.assertLessEqual(len(text.encode("utf-8")), account_apply.MAX_FILE_BYTES)

    def test_settings_at_their_longest_fit_the_settings_file(self) -> None:
        # The columns' own limits (migration 0115): the CA 65536 characters of
        # ASCII, since the form loads it as PEM; the rest 512 or fewer, each
        # written here in four-byte characters.
        provider = mock.Mock(
            issuer="https://" + WIDE * 504,
            client_id=WIDE * 256,
            auth_method="client_secret_basic",
            scopes="openid " + WIDE * 505,
            username_claim=WIDE * 128,
            groups_claim=WIDE * 128,
            admin_group=WIDE * 256,
            reader_group=WIDE * 256,
            button_text=WIDE * 64,
            logout_mode="provider",
            local_login="break_glass_only",
            ca_pem="A" * 65536,
            prompt_login=True,
            enabled=True,
        )
        access = [
            mock.Mock(network=f"2001:db8:{number:x}::/48")
            for number in range(attention.MAX_ACCESS_ENTRIES)
        ]
        with (
            mock.patch("haprion_ui.db.status_access", return_value=access),
            mock.patch("haprion_ui.db.feature_switches", return_value={}),
            mock.patch("haprion_ui.db.oidc_provider", return_value=provider),
        ):
            text = export_tool._yaml(settings_apply.document(object()))
        self.assertLessEqual(len(text.encode("utf-8")), settings_apply.MAX_FILE_BYTES)

    def test_every_profile_at_its_longest_fits_the_profiles_file(self) -> None:
        dns: list[Any] = [
            mock.Mock(id=f"{number:02d}" + "p" * 30, provider_id="d" * 32)
            for number in range(profile_apply.MAX_PROFILES)
        ]
        ndes: list[Any] = [
            mock.Mock(id=f"{number:02d}" + "p" * 30, endpoint="https://" + "e" * 2040)
            for number in range(profile_apply.MAX_PROFILES)
        ]
        with (
            mock.patch.object(
                profile_apply, "DNS", replace(profile_apply.DNS, listed=lambda _c: dns)
            ),
            mock.patch.object(
                profile_apply, "NDES", replace(profile_apply.NDES, listed=lambda _c: ndes)
            ),
        ):
            text = export_tool._yaml(profile_apply.document(object()))
        self.assertLessEqual(len(text.encode("utf-8")), profile_apply.MAX_FILE_BYTES)


if __name__ == "__main__":
    unittest.main()
