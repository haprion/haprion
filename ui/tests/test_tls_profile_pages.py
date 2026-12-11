"""*Settings → TLS profiles* and the Network page's choice (B572, B579, B580).

Held here: the card lists the built-in three first and every cluster's own
after them, one row each, with *Not published* on what the live configuration
does not have yet; a save is the cluster's settings as a saved change, with
only the one profile changed and every other setting kept; a profile a VIP
names cannot be removed; and the Network page offers each cluster's own
profiles after the built-in three.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from haprion.cluster_settings import load_document
from haprion.tls_policy import TLS_1_2_CIPHER_NAMES

from haprion_ui import auth, demo, tls_profiles
from tests.test_login import configuration
from tests.test_settings_cluster import SettingsClusterTestCase

NOW = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)


def networks(partner: str | None = None) -> list[Any]:
    """The demo descriptions; the partner VIP naming `partner` when given."""

    rows = []
    for row in demo.network_rows(NOW):
        if row.cluster == "edge-demo" and partner is not None:
            vips = [
                {**vip, "tls": partner} if vip["name"] == "partner" else vip
                for vip in row.result["vips"]
            ]
            row = replace(row, result={**row.result, "vips": vips})
        rows.append(row)
    return rows


class TlsProfileCase(SettingsClusterTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.network = mock.patch("haprion_ui.db.cluster_networks", return_value=networks())
        self.network.start()
        self.addCleanup(self.network.stop)

    def send(self, client: Any, path: str, **fields: Any) -> Any:
        token = client.cookies[auth.SESSION_COOKIE]
        return client.post(
            path,
            data={auth.CSRF_FIELD: auth.csrf_token(token), **fields},
            follow_redirects=False,
        )

    def saved_profiles(self) -> dict[str, Any]:
        (change,) = self.saved_changes
        return {
            profile.name: profile
            for profile in load_document(change["document"].encode()).tls_profiles
        }


class TheCard(TlsProfileCase):
    def card(self) -> str:
        page = str(self.client_for().get("/settings").text)
        return page.split('id="tls-profiles"')[1].split("</section>")[0]

    def test_the_built_in_three_come_first_then_each_cluster_s_own(self) -> None:
        rows = self.card().split("<tbody>")[1].split("<tr")[1:]

        self.assertEqual(len(rows), 4)
        self.assertIn("TLS 1.2 and 1.3", rows[0])
        self.assertIn("TLS 1.3 only", rows[1])
        self.assertIn("TLS 1.2 only", rows[2])
        for row in rows[:3]:
            self.assertIn("Built in", row)
            self.assertIn(">Copy<", row)
            self.assertIn("every cluster", row)
        self.assertIn("tls13-chacha", rows[3])
        self.assertIn("edge-demo", rows[3])
        self.assertIn('href="/settings/tls-profiles/edge-demo/tls13-chacha"', rows[3])
        self.assertIn("X25519MLKEM768, X25519", rows[3])
        self.assertIn("1 of 3", rows[3])

    def test_used_by_counts_the_vips_that_name_each(self) -> None:
        self.network.stop()
        with mock.patch("haprion_ui.db.cluster_networks", return_value=networks("tls13-chacha")):
            rows = self.card().split("<tbody>")[1].split("<tr")[1:]
        self.network.start()

        self.assertIn(">1 VIP<", rows[0])
        self.assertIn(">1 VIP<", rows[3])
        self.assertIn("not used", rows[1])

    def test_a_saved_profile_not_yet_published_says_so(self) -> None:
        draft = mock.Mock(
            document="tls_profiles:\n  saved-only:\n    versions: tls13\n    tls13_suites: [TLS_AES_256_GCM_SHA384]\n",
            revision=2,
            updated_by="operator",
        )
        with mock.patch(
            "haprion_ui.pages.settings.settled_changes", return_value={"settings": draft}
        ):
            card = self.card()

        self.assertIn("saved-only", card)
        self.assertIn("Not published", card)
        self.assertNotIn("tls13-chacha", card)


class TheProfileSPage(TlsProfileCase):
    def test_a_copy_starts_from_the_built_in_one_without_a_name(self) -> None:
        page = self.client_for().get("/settings/tls-profiles/new?from=modern").text

        self.assertIn("Copied from <em>TLS 1.3 only</em>", page)
        self.assertIn('<option value="tls13" selected>', page)
        self.assertIn('name="name" value=""', page)
        self.assertIn('value="node" data-tls-curves-mode checked', page)
        #
        # The TLS 1.2 group stays, greyed, with the catalogue ticked (B572).
        #
        tls12 = page.split('data-tls-group="tls12"')[1].split("</div>\n      </div>")[0]
        self.assertIn("field-idle-group", page.split('data-tls-group="tls12"')[0][-80:])
        self.assertEqual(tls12.count("checked disabled"), len(TLS_1_2_CIPHER_NAMES))

    def test_a_new_profile_is_saved_with_every_other_setting_kept(self) -> None:
        response = self.send(
            self.client_for(),
            "/settings/tls-profiles/new",
            cluster="edge-demo",
            name="old-client",
            versions="tls12",
            ciphers=["ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256"],
            suites=["TLS_AES_128_GCM_SHA256"],
            curves_mode="node",
        )

        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/settings#tls-profiles")
        (change,) = self.saved_changes
        settings = load_document(change["document"].encode())
        self.assertEqual(
            [profile.name for profile in settings.tls_profiles], ["old-client", "tls13-chacha"]
        )
        added = settings.tls_profiles[0]
        self.assertEqual(
            added.tls12_ciphers, ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384")
        )
        self.assertEqual((added.tls13_suites, added.curves), ((), None))
        self.assertEqual([target.name for target in settings.log_targets], ["graylog", "loki"])
        self.assertIsNotNone(settings.acme_challenge)
        self.assertEqual((change["cluster"], change["kind"]), ("edge-demo", "settings"))

    def test_a_name_the_cluster_has_is_refused_and_nothing_is_saved(self) -> None:
        response = self.send(
            self.client_for(),
            "/settings/tls-profiles/new",
            cluster="edge-demo",
            name="tls13-chacha",
            versions="tls13",
            suites=["TLS_AES_128_GCM_SHA256"],
            curves_mode="node",
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("already has a TLS profile called tls13-chacha", response.text)
        self.assertEqual(self.saved_changes, [])

    def test_what_the_form_is_missing_is_said_in_its_words(self) -> None:
        for fields, said in (
            (
                {"name": "", "versions": "tls13", "suites": ["TLS_AES_128_GCM_SHA256"]},
                "needs a name",
            ),
            ({"name": "p", "versions": "tls13"}, "Tick at least one TLS 1.3 suite."),
            (
                {"name": "p", "versions": "tls12-13", "suites": ["TLS_AES_128_GCM_SHA256"]},
                "Tick at least one TLS 1.2 cipher.",
            ),
            (
                {
                    "name": "p",
                    "versions": "tls13",
                    "suites": ["TLS_AES_128_GCM_SHA256"],
                    "curves_mode": "chosen",
                },
                "Tick at least one curve",
            ),
            (
                {"name": "modern", "versions": "tls13", "suites": ["TLS_AES_128_GCM_SHA256"]},
                "name of a built-in profile",
            ),
            (
                {"name": "Upper", "versions": "tls13", "suites": ["TLS_AES_128_GCM_SHA256"]},
                "The name must be",
            ),
        ):
            with self.subTest(said=said):
                response = self.send(
                    self.client_for(), "/settings/tls-profiles/new", cluster="edge-demo", **fields
                )
                self.assertEqual(response.status_code, 400)
                self.assertIn(said, response.text)
        self.assertEqual(self.saved_changes, [])

    def test_an_edit_replaces_the_profile_and_keeps_the_cluster_and_the_name(self) -> None:
        client = self.client_for()
        page = client.get("/settings/tls-profiles/edge-demo/tls13-chacha").text
        self.assertIn('name="name" value="tls13-chacha"', page)
        self.assertIn("readonly", page.split('name="name"')[1].split(">")[0])
        self.assertIn('value="chosen" data-tls-curves-mode checked', page)

        response = self.send(
            client,
            "/settings/tls-profiles/edge-demo/tls13-chacha",
            expected_head="a" * 40,
            saved_revision="",
            name="renamed",
            versions="tls13",
            suites=["TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384"],
            curves_mode="node",
            curves=["X25519"],
        )

        self.assertEqual(response.status_code, 303, response.text)
        profiles = self.saved_profiles()
        self.assertEqual(list(profiles), ["tls13-chacha"])
        self.assertEqual(
            profiles["tls13-chacha"].tls13_suites,
            ("TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"),
        )
        self.assertIsNone(profiles["tls13-chacha"].curves)

    def test_settings_saved_again_meanwhile_draw_the_form_again_as_typed(self) -> None:
        from haprion_ui import db

        with mock.patch("haprion_ui.db.save_cluster_change", side_effect=db.DraftConflict("moved")):
            response = self.send(
                self.client_for(),
                "/settings/tls-profiles/edge-demo/tls13-chacha",
                expected_head="a" * 40,
                saved_revision="4",
                versions="tls13",
                suites=["TLS_AES_256_GCM_SHA384"],
                curves_mode="node",
            )

        self.assertEqual(response.status_code, 409)
        self.assertIn("saved again while this page was open", response.text)
        self.assertIn('value="TLS_AES_256_GCM_SHA384" checked', response.text)

    def test_a_profile_that_is_not_there_says_so(self) -> None:
        response = self.client_for().get("/settings/tls-profiles/edge-demo/nowhere")

        self.assertEqual(response.status_code, 409)
        self.assertIn("The TLS profile is not there", response.text)


class ARemoval(TlsProfileCase):
    def test_a_profile_no_vip_names_is_removed_and_the_rest_kept(self) -> None:
        client = self.client_for()
        page = client.get("/settings/tls-profiles/edge-demo/tls13-chacha").text
        self.assertIn('href="/settings/tls-profiles/edge-demo/tls13-chacha/remove"', page)

        response = self.send(
            client,
            "/settings/tls-profiles/edge-demo/tls13-chacha/remove",
            expected_head="a" * 40,
            saved_revision="",
        )

        self.assertEqual(response.status_code, 303, response.text)
        (change,) = self.saved_changes
        settings = load_document(change["document"].encode())
        self.assertEqual(settings.tls_profiles, ())
        self.assertEqual([target.name for target in settings.log_targets], ["graylog", "loki"])

    def test_a_profile_a_vip_names_cannot_be_removed(self) -> None:
        """B579, felväg 2: the button is greyed with the VIPs, and the post is refused."""

        self.network.stop()
        with mock.patch("haprion_ui.db.cluster_networks", return_value=networks("tls13-chacha")):
            client = self.client_for()
            page = client.get("/settings/tls-profiles/edge-demo/tls13-chacha").text
            response = self.send(
                client,
                "/settings/tls-profiles/edge-demo/tls13-chacha/remove",
                expected_head="a" * 40,
                saved_revision="",
            )
        self.network.start()

        self.assertIn('disabled title="Used by partner"', page)
        self.assertEqual(response.status_code, 409)
        self.assertIn("Used by partner.", response.text)
        self.assertEqual(self.saved_changes, [])


class TheNetworkPageOffersTheClusterSOwn(TlsProfileCase):
    def editable(self) -> str:
        client = self.client(
            replace(configuration(), management_writes=True, clusters=demo.CLUSTERS)
        )
        self.account = replace(self.account, role="admin")
        self.sign_in(client)
        return str(client.get("/network").text)

    def test_the_built_in_three_then_the_cluster_s_profiles(self) -> None:
        page = self.editable()
        select = page.split('aria-label="TLS profile for VIP partner">')[1].split("</select>")[0]

        self.assertEqual(
            [part.split('"')[0] for part in select.split('value="')[1:]],
            ["", "tls12only", "intermediate", "modern", "tls13-chacha"],
        )
        spare = page.split('aria-label="TLS profile for the new VIP">')[1].split("</select>")[0]
        self.assertIn('value="tls13-chacha"', spare)

    def test_a_vip_s_profile_is_shown_by_its_name(self) -> None:
        self.network.stop()
        with mock.patch("haprion_ui.db.cluster_networks", return_value=networks("tls13-chacha")):
            page = self.editable()
        self.network.start()

        select = page.split('aria-label="TLS profile for VIP partner">')[1].split("</select>")[0]
        self.assertIn('<option value="tls13-chacha" selected>tls13-chacha</option>', select)

    def test_a_name_the_cluster_does_not_have_is_kept_not_changed(self) -> None:
        self.network.stop()
        with mock.patch("haprion_ui.db.cluster_networks", return_value=networks("gone")):
            page = self.editable()
        self.network.start()

        select = page.split('aria-label="TLS profile for VIP partner">')[1].split("</select>")[0]
        self.assertIn('<option value="gone" selected>gone</option>', select)

    def test_the_label_names_a_built_in_choice_by_its_versions(self) -> None:
        self.assertEqual(tls_profiles.label("modern"), "TLS 1.3 only")
        self.assertEqual(tls_profiles.label("tls13-chacha"), "tls13-chacha")
