"""The WAF group on the object form (Fas 21 steg 5, B231, B234)."""

from __future__ import annotations

import json
import unittest
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest import mock

import yaml
from haprion.proxy_model import ModelError, load_written

from haprion_ui import waf, waf_work
from haprion_ui.db import ClusterObjects, FeatureSwitch, ProxyDraft, VpatchRule
from haprion_ui.editor_flow import duplicated
from haprion_ui.form_groups import form_groups
from haprion_ui.preview import DEFAULTS, build_document, form_from_document
from haprion_ui.templates import TEMPLATES
from tests.test_editor_page import COMMIT, OBJECTS, OBSERVED, SHOP, EditorTestCase

EXCEPTION = {
    "rule": 942100,
    "field": "ARGS:q",
    "paths": ["/search"],
    "by": "admin",
    "at": "2026-10-03T09:10:00Z",
}


def stored(block: str) -> str:
    return SHOP + block


class TheFormSaysWhatTheObjectSays(unittest.TestCase):
    def test_an_object_with_the_engine_opens_and_is_written_back_the_same(self) -> None:
        document = stored(
            "waf:\n  mode: block\n  on_engine_error: deny\n  paranoia: 2\n  exceptions:\n"
            "  - rule: 942100\n    field: ARGS:q\n    paths: [/search, /find]\n"
            "    by: admin\n    at: 2026-10-03T09:10:00Z\n"
        )
        form = form_from_document(document)
        self.assertEqual(
            (form["waf_mode"], form["waf_engine_error"], form["waf_paranoia"]),
            ("block", "deny", "2"),
        )
        carried = json.loads(form["waf_exceptions"])
        self.assertEqual(carried[0]["paths"], ["/find", "/search"])
        self.assertEqual(carried[0]["at"], "2026-10-03T09:10:00Z")
        written = yaml.safe_load(build_document(form))["waf"]
        self.assertEqual(written["mode"], "block")
        self.assertEqual(written["exceptions"][0]["rule"], 942100)

    def test_a_non_number_in_observe_is_refused_by_the_field_s_name(self) -> None:
        # Review 2026-12-06: the message called it "observed level"; the field is *Observe level* (26-12-07).
        form = form_from_document(stored("waf:\n  mode: block\n  paranoia: 1\n"))
        with self.assertRaisesRegex(ValueError, "the WAF observe level must be 2, 3 or 4"):
            build_document({**form, "waf_observe": "x"})

    def test_an_observed_level_opens_and_is_written_back_and_none_writes_nothing(self) -> None:
        # B557: `observe` above the strictness; an object without it gets no key.
        form = form_from_document(stored("waf:\n  mode: block\n  paranoia: 1\n  observe: 3\n"))
        self.assertEqual((form["waf_paranoia"], form["waf_observe"]), ("1", "3"))
        self.assertEqual(yaml.safe_load(build_document(form))["waf"]["observe"], 3)
        plain = form_from_document(stored("waf:\n  mode: block\n"))
        self.assertEqual(plain["waf_observe"], "")
        self.assertNotIn("observe", yaml.safe_load(build_document(plain))["waf"])

    def test_an_application_opens_and_is_written_back_and_none_writes_nothing(self) -> None:
        # B569: the rule set's exceptions for an application; an object without one gets no key.
        form = form_from_document(stored("waf:\n  mode: block\n  application: nextcloud\n"))
        self.assertEqual(form["waf_application"], "nextcloud")
        self.assertEqual(yaml.safe_load(build_document(form))["waf"]["application"], "nextcloud")
        plain = form_from_document(stored("waf:\n  mode: block\n"))
        self.assertEqual(plain["waf_application"], "")
        self.assertNotIn("application", yaml.safe_load(build_document(plain))["waf"])
        # Kept with the engine off, as the strictness is.
        off = form_from_document(stored("waf:\n  mode: off\n  application: wordpress\n"))
        self.assertEqual(yaml.safe_load(build_document(off))["waf"]["application"], "wordpress")

    def test_a_raw_port_writes_no_waf_whatever_the_hidden_fields_hold(self) -> None:
        """26-12-10: a strictness, observe level or application left from http was a `waf`
        block the model refuses on a raw port, and the object could not be saved."""

        from haprion.proxy_model import load_proxy

        from haprion_ui.preview import shown_only

        form = dict(
            DEFAULTS,
            name="db",
            protocol="tcp",
            tcp_port="5432",
            servers="192.0.2.10:5432",
            waf_mode="block",
            waf_engine_error="allow",
            waf_paranoia="2",
            waf_observe="3",
            waf_application="nextcloud",
            waf_large_bodies="/upload",
            waf_log_only_from=("office",),
            waf_log_only_ranges="192.0.2.7",
        )
        document = build_document(shown_only(form))
        self.assertNotIn("waf", yaml.safe_load(document))
        load_proxy("db", document.encode())

    def test_defaults_left_unsaid_and_an_unquoted_off_are_the_same_settings(self) -> None:
        form = form_from_document(stored("waf:\n  mode: off\n  exceptions: [{rule: 920350}]\n"))
        self.assertEqual(form["waf_mode"], "off")
        self.assertEqual(json.loads(form["waf_exceptions"]), [{"rule": 920350}])
        written = yaml.safe_load(build_document(form))["waf"]
        self.assertEqual(
            written,
            {
                "mode": "off",
                "on_engine_error": "deny",
                "paranoia": 1,
                "exceptions": [{"rule": 920350}],
            },
        )
        self.assertEqual(form_from_document(stored("waf: {}\n"))["waf_mode"], "log")

    def test_an_object_that_chose_to_let_through_keeps_it_through_the_form(self) -> None:
        """B357 moved the default to deny; what the form once wrote out stays as it was."""

        for mode in ("block", "off"):
            with self.subTest(mode):
                form = form_from_document(
                    stored(f"waf:\n  mode: {mode}\n  on_engine_error: allow\n  paranoia: 1\n")
                )
                self.assertEqual(form["waf_engine_error"], "allow")
                written = yaml.safe_load(build_document(form))["waf"]
                self.assertEqual(written["on_engine_error"], "allow")

    def test_off_with_nothing_to_keep_is_an_object_without_the_engine(self) -> None:
        self.assertNotIn(
            "waf",
            yaml.safe_load(
                build_document(dict(DEFAULTS, name="shop", servers="198.51.100.10:8080"))
            ),
        )
        form = form_from_document(stored("waf: {mode: 'off'}\n"))
        self.assertNotIn("waf", yaml.safe_load(build_document(form)))

    def test_large_bodies_survive_the_form_and_are_written_one_path_a_line(self) -> None:
        # Review 2026-10-04 F1, B243: a save from the form must not drop them.
        form = form_from_document(
            stored("waf:\n  mode: block\n  large_bodies: [/upload, /api/files]\n")
        )
        self.assertEqual(form["waf_large_bodies"], "/upload\n/api/files")
        self.assertEqual(
            yaml.safe_load(build_document(form))["waf"]["large_bodies"], ["/upload", "/api/files"]
        )
        written = yaml.safe_load(build_document(dict(form, waf_large_bodies="\r\n /x \r\n\r\n")))
        self.assertEqual(written["waf"]["large_bodies"], ["/x"])
        self.assertNotIn(
            "large_bodies", yaml.safe_load(build_document(dict(form, waf_large_bodies="")))["waf"]
        )

    def test_whom_it_only_logs_survives_the_form_groups_apart_from_addresses(self) -> None:
        document = stored(
            "waf:\n  mode: block\n  log_only_from: [203.0.113.10, office, 'country:SE']\n"
        )
        form = form_from_document(document, networks=("office",))
        self.assertEqual(form["waf_log_only_from"], ("office",))
        self.assertEqual(form["waf_log_only_ranges"], "203.0.113.10\ncountry:SE")
        self.assertEqual(
            yaml.safe_load(build_document(form))["waf"]["log_only_from"],
            ["office", "203.0.113.10", "country:SE"],
        )
        plain = form_from_document(stored("waf:\n  mode: block\n  log_only_from: []\n"))
        self.assertNotIn("log_only_from", yaml.safe_load(build_document(plain))["waf"])
        # Kept with nothing blocking, as the rest of the group is.
        off = form_from_document(stored("waf:\n  mode: off\n  log_only_from: [192.0.2.7]\n"))
        self.assertEqual(yaml.safe_load(build_document(off))["waf"]["log_only_from"], ["192.0.2.7"])

    def test_a_copy_starts_with_nobody_only_logged(self) -> None:
        form = form_from_document(
            stored("waf:\n  mode: block\n  log_only_from: [office, 192.0.2.7]\n"),
            networks=("office",),
        )
        copied = {**duplicated(form), "hostnames": "copy.example.com", "servers": "192.0.2.9:80"}
        self.assertNotIn("log_only_from", yaml.safe_load(build_document(copied))["waf"])

    def test_an_exception_for_a_response_rule_is_refused_with_the_models_reason(self) -> None:
        """B609: the editor saves through the model; 950xxx to 956xxx never run."""

        form = dict(
            DEFAULTS,
            name="shop",
            hostnames="shop.example.com",
            servers="198.51.100.10:8080",
            waf_mode="log",
            waf_exceptions=json.dumps([{"rule": 951120}]),
        )
        document = build_document(dict(form, redirect_http=False)).replace(
            "protocol: https", "protocol: http"
        )
        with self.assertRaises(ModelError) as raised:
            load_written("shop", document.encode())
        self.assertIn(
            "951120 inspects the response, which the engine is not given", str(raised.exception)
        )

    def test_an_exception_for_the_field_of_an_upload_is_saved(self) -> None:
        """Pass 42: the engine names the field since 0.9.2; refused before that (B604)."""

        form = dict(
            DEFAULTS,
            name="shop",
            hostnames="shop.example.com",
            servers="198.51.100.10:8080",
            waf_mode="log",
            waf_exceptions=json.dumps([{"rule": 933110, "field": "FILES:upload"}]),
        )
        document = build_document(dict(form, redirect_http=False)).replace(
            "protocol: https", "protocol: http"
        )
        waf = load_written("shop", document.encode()).waf
        exceptions = waf.exceptions if waf is not None else ()
        self.assertEqual([(e.rule, e.field) for e in exceptions], [(933110, "FILES:upload")])

    def test_exceptions_the_form_cannot_read_are_refused(self) -> None:
        for carried in ("{", '{"rule": 1}', "[1"):
            with self.subTest(carried=carried), self.assertRaises(ValueError):
                build_document(
                    dict(
                        DEFAULTS,
                        name="shop",
                        servers="198.51.100.10:8080",
                        waf_mode="log",
                        waf_exceptions=carried,
                    )
                )

    def test_the_closed_group_says_mode_strictness_and_exceptions_with_a_shield(self) -> None:
        def line(**fields: Any) -> tuple[str, tuple[tuple[str, str, str], ...]]:
            state = form_groups(dict(DEFAULTS, **fields))["waf"]
            return state.summary, tuple((b.text, b.kind, b.icon) for b in state.badges)

        self.assertEqual(line(), ("Off", ()))
        self.assertEqual(
            line(waf_mode="log"), ("CRS logs, strictness 1", (("Logging", "warning", "shield"),))
        )
        exceptions = json.dumps([EXCEPTION, {"rule": 920350}])
        self.assertEqual(
            line(waf_mode="block", waf_paranoia="3", waf_exceptions=exceptions),
            (
                "CRS blocks, strictness 3 · 2 exceptions",
                (("Blocking", "critical", "shield"),),
            ),
        )
        self.assertEqual(line(waf_exceptions=json.dumps([EXCEPTION])), ("Off · 1 exception", ()))
        self.assertEqual(
            line(waf_mode="block", waf_observe="2")[0], "CRS blocks, strictness 1 · observing 2"
        )
        # B628: both protections, and red as soon as either refuses visitors.
        self.assertEqual(
            line(waf_mode="log", waf_patching="block"),
            (
                "Virtual patching blocks · CRS logs, strictness 1",
                (("Blocking", "critical", "shield"),),
            ),
        )
        patch = json.dumps([{"patch": "vpatch-CVE-2099-0001", "by": "admin"}])
        self.assertEqual(
            line(waf_patching="log", waf_patch_exceptions=patch),
            (
                "Virtual patching logs · CRS off · 1 exception",
                (("Logging", "warning", "shield"),),
            ),
        )
        # Whom it only logs, said while there is somebody it refuses.
        spared = {"waf_log_only_from": ("office",), "waf_log_only_ranges": "192.0.2.7"}
        self.assertEqual(
            line(waf_mode="block", **spared)[0],
            "CRS blocks, strictness 1 · office · 1 address only logged",
        )
        self.assertEqual(line(waf_mode="log", **spared)[0], "CRS logs, strictness 1")
        # B569, mock v3: the application by the name a person reads.
        self.assertEqual(
            line(waf_mode="log", waf_application="wordpress")[0],
            "CRS logs, strictness 1 · WordPress",
        )
        self.assertEqual(
            line(
                waf_mode="block",
                waf_observe="2",
                waf_application="phpmyadmin",
                waf_exceptions=json.dumps([EXCEPTION]),
            )[0],
            "CRS blocks, strictness 1 · observing 2 · phpMyAdmin · 1 exception",
        )


def node(name: str, version: str | None, *, reported: bool = True) -> dict[str, Any]:
    status: dict[str, Any] = {}
    if reported:
        status["waf_engine"] = {"version": version, "active": False}
    return {"name": name, "status": status}


class WhereTheEngineIs(unittest.TestCase):
    def test_the_manager_and_every_node_of_the_cluster(self) -> None:
        objects = [SimpleNamespace(result={"waf": {"engine": "0.9.0-2", "crs": "4.25.1"}})]
        statuses = [
            SimpleNamespace(
                cluster="alpha",
                result={"nodes": [node("node-a", "0.9.0-2"), node("node-b", "0.9.0-2")]},
            ),
            SimpleNamespace(
                cluster="beta",
                result={
                    "nodes": [
                        node("lb-01", None),
                        node("lb-02", "x", reported=False),
                        node("lb-03", "0.9.0-1"),
                    ]
                },
            ),
        ]
        engine = waf.engine(objects, statuses)
        self.assertEqual(engine.unavailable("alpha"), "")
        self.assertEqual(
            engine.unavailable("beta"), "The WAF engine is not installed on lb-01 and lb-02."
        )
        without = waf.engine(
            [SimpleNamespace(result={"waf": {"engine": None, "crs": "4.25.1"}})], statuses
        )
        self.assertEqual(
            without.unavailable("alpha"), "The WAF engine is not installed on the manager."
        )
        self.assertEqual(
            waf.engine([], statuses).unavailable("beta"),
            "The WAF engine is not installed on lb-01 and lb-02. "
            "The installed WAF engine has not been read yet; try again in a minute.",
        )
        self.assertEqual(
            waf.engine([], []).unavailable("beta"),
            "The installed WAF engine has not been read yet; try again in a minute.",
        )
        self.assertEqual(waf.engine([], []).summary(), "Not read yet")


def patching_node(name: str, engine: str | None) -> dict[str, Any]:
    status = node(name, "0.9.0-2")
    status["status"]["vpatch_engine"] = {"version": engine, "active": False}
    return status


def objects_with(document: str, versions: dict[str, Any] | None) -> ClusterObjects:
    result = dict(OBJECTS.result, objects=[dict(OBJECTS.result["objects"][0], document=document)])
    if versions is not None:
        result["waf"] = versions
    return replace(OBJECTS, result=result)


STATUS = SimpleNamespace(
    cluster="alpha",
    observed_at=OBSERVED,
    outcome="done",
    result={"nodes": [node("node-a", "0.9.0-2"), node("node-b", "0.9.0-2")]},
    warnings=[],
    error=None,
    poll_error=None,
)


def status_of(*nodes: dict[str, Any]) -> Any:
    return SimpleNamespace(**{**vars(STATUS), "result": {"nodes": list(nodes)}})


VERSIONS = {"engine": "0.9.0-2", "crs": "4.25.1"}


class TheGroupOnTheEditor(EditorTestCase):
    def page(
        self,
        document: str = SHOP,
        *,
        versions: dict[str, Any] | None = VERSIONS,
        statuses: list[Any] | None = None,
    ) -> str:
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(document, versions)]
            ),
            mock.patch(
                "haprion_ui.db.cluster_statuses",
                return_value=[STATUS] if statuses is None else statuses,
            ),
        ):
            return str(self.editor().get("/proxies/alpha/shop/edit").text)

    def switch_off(self) -> None:
        self.switches = {
            "waf_engine": FeatureSwitch(
                name="waf_engine",
                enabled=False,
                remembered={},
                updated_at=OBSERVED,
                updated_by="admin",
            )
        }

    def test_offered_where_the_engine_is_installed(self) -> None:
        text = self.page()
        self.assertIn('<select name="waf_mode"', text)
        self.assertIn('<textarea name="waf_large_bodies"', text)
        self.assertIn('<span class="field-title">CRS strictness level</span>', text)
        self.assertNotIn("The WAF engine is not installed", text)

    PATCHED = (patching_node("node-a", "0.9.0-2"), patching_node("node-b", "0.9.0-2"))

    @staticmethod
    def opening(text: str, name: str) -> str:
        """The tag of the field the group draws, or empty where it draws none."""

        for tag in ("<select", "<textarea"):
            if f'{tag} name="{name}"' in text:
                return text.split(f'{tag} name="{name}"', 1)[1].split(">", 1)[0]
        return ""

    def only(self, *on: str) -> None:
        self.switches = {
            name: FeatureSwitch(
                name=name,
                enabled=name in on,
                remembered={},
                updated_at=OBSERVED,
                updated_by="admin",
            )
            for name in ("waf_engine", "virtual_patching")
        }

    def test_virtual_patching_is_the_first_choice_and_off_until_chosen(self) -> None:
        """B628: beside the rule set, each by itself; a new object starts with neither."""

        text = self.page(statuses=[status_of(*self.PATCHED)])
        choice = text.split('<select name="waf_patching"', 1)[1].split("</select>", 1)[0]
        self.assertIn("<option selected>off</option><option>log</option>", choice)
        order = (
            *("waf_patching", "waf_mode", "waf_paranoia", "waf_observe", "waf_application"),
            *("waf_engine_error", "waf_large_bodies"),
        )
        places = [text.index(f' name="{name}"') for name in order]
        self.assertEqual(places, sorted(places))
        for name in order:
            self.assertEqual(text.count(f'name="{name}"'), 1, name)

    def test_virtual_patching_waits_for_its_engine_on_every_node(self) -> None:
        text = self.page(statuses=[status_of(self.PATCHED[0], patching_node("node-b", None))])
        self.assertIn("The virtual patching engine is not installed on node-b.", text)
        self.assertIn('<input type="hidden" name="waf_patching" value="off">', text)
        self.assertTrue(self.opening(text, "waf_mode"), "the rule set does not wait for it")
        used = self.page(
            stored("waf:\n  mode: off\n  virtual_patching: block\n"),
            statuses=[status_of(self.PATCHED[0], patching_node("node-b", None))],
        )
        self.assertIn('<select name="waf_patching"', used)

    def test_each_switch_offers_its_own_protection_alone(self) -> None:
        statuses = [status_of(*self.PATCHED)]
        self.only("virtual_patching")
        text = self.page(statuses=statuses)
        self.assertIn('<select name="waf_patching"', text)
        self.assertIn('<input type="hidden" name="waf_mode" value="off">', text)
        self.assertFalse(self.opening(text, "waf_paranoia"))
        self.only("waf_engine")
        text = self.page(statuses=statuses)
        self.assertIn('<select name="waf_mode"', text)
        self.assertIn('<input type="hidden" name="waf_patching" value="off">', text)
        self.only()
        text = self.page(statuses=statuses)
        self.assertNotIn('<span class="form-group-title">WAF</span>', text)
        for name in ("waf_patching", "waf_mode", "waf_engine_error", "waf_large_bodies"):
            self.assertEqual(text.count(f'name="{name}"'), 1, name)

    def test_what_depends_on_a_choice_is_greyed_by_it_alone(self) -> None:
        def idle(document: str) -> set[str]:
            text = self.page(stored(document), statuses=[status_of(*self.PATCHED)])
            names = (
                *("waf_paranoia", "waf_observe", "waf_application"),
                *("waf_engine_error", "waf_large_bodies"),
                *("waf_log_only_from", "waf_log_only_ranges"),
            )
            return {name for name in names if "field-idle" in self.opening(text, name)}

        crs = {"waf_paranoia", "waf_observe", "waf_application"}
        refusing = {"waf_engine_error", "waf_log_only_from", "waf_log_only_ranges"}
        self.assertEqual(idle("waf:\n  mode: off\n  virtual_patching: block\n"), crs)
        self.assertEqual(idle("waf:\n  mode: off\n  virtual_patching: log\n"), crs | refusing)
        self.assertEqual(idle("waf:\n  mode: block\n"), set())
        self.assertEqual(idle("waf:\n  mode: off\n"), crs | refusing | {"waf_large_bodies"})

    def test_a_patching_choice_is_saved_and_off_writes_nothing(self) -> None:
        statuses = [status_of(*self.PATCHED)]
        answer = self.post(statuses=statuses, waf_mode="off", waf_patching="block")
        self.assertEqual(answer.status_code, 303, answer.text)
        self.assertEqual(yaml.safe_load(self.saved[-1]["yaml"])["waf"]["virtual_patching"], "block")
        answer = self.post(statuses=statuses, waf_mode="log", waf_patching="off")
        self.assertEqual(answer.status_code, 303, answer.text)
        self.assertNotIn("virtual_patching", self.saved[-1]["yaml"])

    def test_both_levels_are_named_levels_and_observe_offers_plain_levels(self) -> None:
        """26-12-07: *Strictness level* and *Observe level*; the observe options are the levels alone.

        The text "found, does not block" sat on level 2 only, so it said nothing of 3 and 4, and
        was hidden where the strictness is 2. Strictness keeps its scale's two ends.
        """

        text = self.page()
        self.assertIn('<span class="field-title">CRS strictness level</span>', text)
        self.assertIn(
            '<span class="field-title">CRS observe level <span class="optional">(optional)</span></span>',
            text,
        )
        observe = text.split('<select name="waf_observe"', 1)[1].split("</select>", 1)[0]
        labels = [part.split(">", 1)[1].split("<", 1)[0] for part in observe.split("<option")[1:]]
        self.assertEqual(labels, ["no", "2", "3", "4"])
        strictness = text.split('<select name="waf_paranoia"', 1)[1].split("</select>", 1)[0]
        self.assertIn("1 · fewest false alarms", strictness)
        self.assertIn("4 · strictest", strictness)

    def test_a_strictness_that_is_not_a_level_is_refused_by_the_field_s_name(self) -> None:
        """The form's own refusal is for what is not a number; a number out of range is the model's."""

        form = form_from_document(stored("waf:\n  mode: block\n  paranoia: 1\n"))
        with self.assertRaisesRegex(ValueError, "the WAF strictness level must be 1, 2, 3 or 4"):
            build_document({**form, "waf_paranoia": "x"})

    def test_the_application_is_first_on_the_second_row_with_the_three_by_name(self) -> None:
        """B569, mock v3: *Application exceptions (optional)* between Observe level and Large bodies."""

        text = self.page(stored("waf:\n  mode: block\n  application: phpmyadmin\n"))
        self.assertIn(
            '<span class="field-title">CRS application exceptions <span class="optional">(optional)</span></span>',
            text,
        )
        self.assertLess(text.index('name="waf_observe"'), text.index('name="waf_application"'))
        self.assertLess(text.index('name="waf_application"'), text.index('name="waf_large_bodies"'))
        chosen = text.split('<select name="waf_application"', 1)[1].split("</select>", 1)[0]
        options = [
            (part.split('value="', 1)[1].split('"', 1)[0], part.split(">", 1)[1].split("<", 1)[0])
            for part in chosen.split("<option")[1:]
        ]
        self.assertEqual(
            options,
            [
                ("", "none"),
                ("nextcloud", "Nextcloud"),
                ("phpmyadmin", "phpMyAdmin"),
                ("wordpress", "WordPress"),
            ],
        )
        self.assertIn('<option value="phpmyadmin" selected>', chosen)

    def test_an_application_is_saved_and_one_there_is_none_for_is_refused(self) -> None:
        response = self.post(waf_mode="block", waf_application="wordpress")
        self.assertEqual(response.status_code, 303, response.text)
        self.assertIn("application: wordpress", self.saved[0]["yaml"])
        refused = self.post(waf_mode="block", waf_application="drupal")
        self.assertEqual(refused.status_code, 200, refused.text)
        self.assertIn(
            "<code>shop.waf.application</code> must be one of: nextcloud, phpmyadmin, wordpress",
            refused.text,
        )
        self.assertEqual(len(self.saved), 1)

    def test_large_bodies_says_what_it_leaves_uninspected(self) -> None:
        """B333: the field is an exemption from full inspection, and says so where it is set."""

        text = self.page(stored("waf:\n  mode: block\n"))
        field = text.split('<textarea name="waf_large_bodies"', 1)[1].split("</label>", 1)[0]
        self.assertIn("for bodies over 15 kB: the first 15 kB is inspected", field)
        self.assertIn("On other paths they are refused.", field)

    def test_engine_not_answering_is_greyed_unless_the_object_blocks(self) -> None:
        """A4 (B587): in `log` nothing is refused either way; the value is kept for `block`."""

        def field(document: str) -> str:
            text = self.page(stored(document))
            return text.split('<select name="waf_engine_error"', 1)[1].split(">", 1)[0]

        self.assertIn("field-idle", field("waf:\n  mode: log\n  on_engine_error: deny\n"))
        self.assertNotIn("field-idle", field("waf:\n  mode: block\n"))

    def test_the_closed_group_draws_its_shield_in_the_mode_colour(self) -> None:
        # 26-10-04: whether the engine refuses visitors, seen at a glance.
        text = self.page(stored("waf:\n  mode: block\n"))
        head = text.split('<span class="form-group-title">WAF</span>', 1)[1].split("</summary>", 1)[
            0
        ]
        self.assertIn("CRS blocks, strictness 1", head)
        self.assertIn(
            'class="status-badge status-badge-critical form-group-badge form-group-icon"'
            ' role="img" aria-label="Blocking"',
            head,
        )
        self.assertNotIn("form-group-icon", self.page().split("</form>", 1)[0])

    def test_waiting_for_the_engine_says_where_it_is_missing_and_offers_no_mode(self) -> None:
        text = self.page(versions={"engine": None, "crs": "4.25.1"})
        self.assertIn("The WAF engine is not installed on the manager.", text)
        self.assertNotIn('<select name="waf_mode"', text)
        self.assertIn('<input type="hidden" name="waf_mode" value="off">', text)
        # B231: the sentence alone - nothing to set that the engine would not be there to do.
        self.assertNotIn('<select name="waf_engine_error"', text)
        self.assertNotIn('<select name="waf_paranoia"', text)
        self.assertNotIn("Findings and exceptions in WAF logs", text)
        self.assertIn('<input type="hidden" name="waf_paranoia" value="1">', text)
        self.assertIn('<input type="hidden" name="waf_large_bodies" value="">', text)

    def test_with_the_switch_off_an_object_without_it_carries_hidden_defaults(self) -> None:
        self.switch_off()
        text = self.page()
        self.assertNotIn('<select name="waf_mode"', text)
        self.assertIn('<input type="hidden" name="waf_mode" value="off">', text)

    def test_with_the_switch_off_what_an_unused_engine_keeps_is_carried(self) -> None:
        """26-12-10: large bodies were not carried there, and a save dropped them."""

        self.switch_off()
        text = self.page(
            stored("waf:\n  mode: off\n  application: nextcloud\n  large_bodies: [/upload]\n")
        )
        self.assertNotIn('<select name="waf_mode"', text)
        self.assertIn('<input type="hidden" name="waf_application" value="nextcloud">', text)
        self.assertIn('<input type="hidden" name="waf_large_bodies" value="/upload">', text)

    def test_with_the_switch_off_whom_it_only_logs_is_carried(self) -> None:
        self.switch_off()
        text = self.page(stored("waf:\n  mode: off\n  log_only_from: [192.0.2.7]\n"))
        self.assertNotIn('<select name="waf_mode"', text)
        self.assertIn('<input type="hidden" name="waf_log_only_ranges" value="192.0.2.7">', text)

    def test_what_log_only_from_is_for_is_said_under_it_beside_the_reader_s_address(self) -> None:
        text = self.page(stored("waf:\n  mode: block\n"))
        self.assertIn(
            "<small>The WAF logs requests from these addresses and never blocks them. Use it to "
            "find what an app needs allowed, then clear it.</small>",
            text,
        )
        for address, offered in (("198.51.100.7", True), (None, False)):
            with (
                self.subTest(address),
                mock.patch("haprion_ui.editor_flow.client_address", return_value=address),
            ):
                text = self.page(stored("waf:\n  mode: block\n"))
                button = 'data-own-address="198.51.100.7" hidden>Add your address, 198.51.100.7<'
                self.assertEqual(button in text, offered)
                self.assertEqual("data-own-address" in text, offered)

    def test_an_object_that_uses_it_shows_it_whatever_the_switch_says(self) -> None:
        self.switch_off()
        text = self.page(stored("waf:\n  mode: log\n  exceptions: [{rule: 920350}]\n"))
        self.assertIn('<select name="waf_mode"', text)
        self.assertIn('class="node-table form-exception-table"', text)
        self.assertIn("Findings and exceptions in WAF logs", text)

    def post(
        self,
        document: str = SHOP,
        *,
        statuses: list[Any] | None = None,
        versions: dict[str, Any] | None = VERSIONS,
        **fields: Any,
    ) -> Any:
        client = self.editor()
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(document, versions)]
            ),
            mock.patch(
                "haprion_ui.db.cluster_statuses",
                return_value=[STATUS] if statuses is None else statuses,
            ),
        ):
            return self.submit(
                client,
                "/proxies/alpha/shop/edit",
                **{"action": "save", "waf_engine_error": "allow", "waf_paranoia": "1", **fields},
            )

    COVERED = [
        {"rule": 942100, "field": "ARGS:q", "paths": ["/search"], "by": "admin"},
        {"rule": 942100, "by": "admin"},
    ]

    def test_an_exception_another_covers_is_warned_of_and_the_save_stays_in_the_editor(
        self,
    ) -> None:
        """B597: said where the editor says the rest; nothing is refused, the save goes through."""

        document = stored(yaml.safe_dump({"waf": {"mode": "log", "exceptions": self.COVERED}}))
        page = self.page(document)
        self.assertIn('class="preview-notice notice-warning" data-covered-exception', page)
        self.assertIn(
            "shop: the exception for 942100 (parameter q on /search) is covered by the one "
            "on everything; it lets nothing more through and can be removed.",
            page,
        )
        answer = self.post(
            document, waf_mode="log", waf_exceptions=json.dumps(self.COVERED), action="save"
        )
        self.assertEqual(answer.status_code, 303, answer.text)
        self.assertEqual(answer.headers["location"], "/proxies/alpha/shop/edit?saved=1")
        self.assertEqual(len(self.saved), 1)
        clean = self.post(
            document, waf_mode="log", waf_exceptions=json.dumps(self.COVERED[1:]), action="save"
        )
        self.assertEqual(clean.headers["location"], "/proxies")
        self.assertNotIn("data-covered-exception", self.page(stored("waf:\n  mode: log\n")))

    UNREAD = [
        {"rule": 942100, "field": "ARGS_GET:q", "by": "admin"},
        {"rule": 942100, "field": "ARGS:q", "by": "admin"},
    ]

    def test_an_exception_that_lets_nothing_through_is_warned_of_in_the_editor_and_the_table(
        self,
    ) -> None:
        """B605: one stored before the check is read as before; the editor says it changes nothing."""

        document = stored(yaml.safe_dump({"waf": {"mode": "log", "exceptions": self.UNREAD}}))
        with mock.patch("haprion.crs.installed_reads", return_value={942100: {"ARGS": None}}):
            page = self.page(document)
            self.assertIn('class="preview-notice notice-warning" data-unread-exception', page)
            self.assertEqual(page.count("data-unread-exception"), 1)
            self.assertIn(
                "shop: the exception for 942100 (parameter q, every path) lets nothing through: rule 942100 "
                "reads ARGS, not ARGS_GET, so an exception for ARGS_GET:q would change nothing.",
                page,
            )
            # The table of the form marks the same row, and only it.
            self.assertEqual(page.count(">Not read</span>"), 1)
            answer = self.post(
                document, waf_mode="log", waf_exceptions=json.dumps(self.UNREAD), action="save"
            )
            self.assertEqual(answer.status_code, 303, answer.text)
            self.assertEqual(answer.headers["location"], "/proxies/alpha/shop/edit?saved=1")
            clean = self.post(
                document,
                waf_mode="log",
                waf_exceptions=json.dumps(self.UNREAD[1:]),
                action="save",
            )
            self.assertEqual(clean.headers["location"], "/proxies")
        with mock.patch("haprion.crs.installed_reads", return_value=None):
            self.assertNotIn("data-unread-exception", self.page(document))
            self.assertNotIn(">Not read</span>", self.page(document))

    def test_an_observed_level_at_or_below_the_strictness_is_refused_and_nothing_saved(
        self,
    ) -> None:
        response = self.post(waf_mode="block", waf_paranoia="2", waf_observe="2")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn(
            "must be higher than the strictness, paranoia 2; at or below it the rules already block",
            response.text,
        )
        self.assertEqual(self.saved, [])

    def test_an_observed_level_above_the_strictness_is_saved(self) -> None:
        # What the form sends after the strictness is lowered and a freed level chosen (R03).
        response = self.post(waf_mode="block", waf_paranoia="1", waf_observe="2")
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(len(self.saved), 1)

    def test_a_hand_made_post_cannot_start_the_engine_where_a_node_lacks_it(self) -> None:
        lacking = status_of(node("node-a", "0.9.0-2"), node("node-b", None))
        response = self.post(statuses=[lacking], waf_mode="block")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("The WAF engine is not installed on node-b.", response.text)
        self.assertIn("Nothing was saved.", response.text)
        self.assertEqual(self.saved, [])

    def test_a_hand_made_post_cannot_start_the_engine_while_its_switch_is_off(self) -> None:
        self.switch_off()
        response = self.post(waf_mode="block")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("switched off", response.text)
        self.assertEqual(self.saved, [])

    def test_an_object_using_the_engine_can_still_be_saved_and_turned_off(self) -> None:
        self.switch_off()
        lacking = status_of(node("node-a", None))
        using = stored("waf:\n  mode: log\n")
        for mode in ("log", "off"):
            with self.subTest(mode=mode):
                response = self.post(using, statuses=[lacking], waf_mode=mode)
                self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(len(self.saved), 2)

    def test_renaming_an_object_that_uses_the_engine_is_saved_with_the_switch_off(self) -> None:
        # The old document was read under the new name, failed, and counted as not inspecting.
        self.switch_off()
        lacking = status_of(node("node-a", None))
        response = self.post(
            stored("waf:\n  mode: log\n"), statuses=[lacking], name="shop2", waf_mode="log"
        )
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(len(self.saved), 1)

    def test_a_draft_that_turned_the_engine_off_may_be_set_back_to_the_published_state(
        self,
    ) -> None:
        self.switch_off()
        self.draft = ProxyDraft(
            cluster="alpha",
            object_id="shop",
            yaml=SHOP,
            base_version=12,
            base_hash=COMMIT,
            revision=3,
            updated_by="operator",
            updated_at=OBSERVED,
            deleted=False,
        )
        response = self.post(
            stored("waf:\n  mode: log\n"), waf_mode="log", expected_revision="3", action="draft"
        )
        self.assertEqual(response.status_code, 303, response.text)

    def test_an_unread_engine_is_not_said_to_be_missing_from_the_manager(self) -> None:
        response = self.post(statuses=[STATUS], versions=None, waf_mode="block")
        self.assertIn("has not been read yet", response.text)
        self.assertNotIn("not installed on the manager", response.text)
        self.assertEqual(self.saved, [])

    def test_the_exceptions_are_listed_and_the_unpublished_ones_marked(self) -> None:
        # 26-10-03: see which exceptions Save and publish sends, not a count.
        published = stored(yaml.safe_dump({"waf": {"mode": "log", "exceptions": [EXCEPTION]}}))
        new = {"rule": 920273, "field": "ARGS:id", "by": "admin", "at": "2026-10-03T20:20:02Z"}
        client = self.editor()
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(published, VERSIONS)]
            ),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[STATUS]),
        ):
            text = self.submit(
                client,
                "/proxies/alpha/shop/edit",
                action="check",
                waf_mode="log",
                waf_engine_error="allow",
                waf_paranoia="1",
                waf_exceptions=json.dumps([EXCEPTION, new]),
            ).text
        rows = text.split('class="node-table form-exception-table"', 1)[1].split("</table>", 1)[0]
        self.assertIn("q on /search", rows)
        self.assertIn("parameter id, every path", rows)
        self.assertEqual(rows.count("Not published"), 1, "only the exception not yet published")
        self.assertNotIn("status-critical", rows)
        self.assertNotIn("status-warning", rows)

    def test_remove_draws_the_page_without_it_and_saves_nothing(self) -> None:
        # 26-10-03: change one's mind on the publishing page, not back in WAF logs.
        other = {"rule": 920273, "field": "ARGS:id", "by": "admin", "at": "2026-10-03T20:20:02Z"}
        client = self.editor()
        with mock.patch("haprion_ui.db.cluster_statuses", return_value=[STATUS]):
            text = self.submit(
                client,
                "/proxies/alpha/shop/edit",
                drop_exception="0",
                waf_mode="log",
                waf_engine_error="allow",
                waf_paranoia="1",
                waf_exceptions=json.dumps([EXCEPTION, other]),
            ).text
        rows = text.split('class="node-table form-exception-table"', 1)[1].split("</table>", 1)[0]
        self.assertNotIn("q on /search", rows)
        self.assertIn("parameter id, every path", rows)
        self.assertIn('value="0" class="secondary-button" formnovalidate>Remove', rows)
        carried = text.split('name="waf_exceptions" value="', 1)[1].split('"', 1)[0]
        self.assertEqual(json.loads(carried.replace("&#34;", '"').replace("&quot;", '"')), [other])
        self.assertEqual(self.saved, [], "removed from the form, not saved")
        self.assertNotIn("lines of YAML", text, "a change, not a question: no verdict")

    def test_a_patch_let_through_is_listed_in_words_and_removed_from_its_own_list(self) -> None:
        """B628: beside the rule set's, by the patch's name; `p0` is the first of the patches."""

        self.vpatch_rules = [
            VpatchRule(
                name="vpatch-CVE-2099-0001",
                label="Example Shop - SQL injection in the search",
                description="",
                cves=["CVE-2099-0001"],
                changed_at=OBSERVED,
            )
        ]
        fields: dict[str, Any] = {
            "waf_mode": "log",
            "waf_patching": "block",
            "waf_exceptions": json.dumps([EXCEPTION]),
            "waf_patch_exceptions": json.dumps(
                [{"patch": "vpatch-CVE-2099-0001", "paths": ["/search"], "by": "admin"}]
            ),
        }
        rows = self.post(action="check", **fields).text
        rows = rows.split('class="node-table form-exception-table"', 1)[1].split("</table>", 1)[0]
        self.assertIn("Example Shop: SQL injection in the search", rows)
        self.assertIn("CVE-2099-0001", rows)
        self.assertIn('name="drop_exception" value="0"', rows)
        self.assertIn('name="drop_exception" value="p0"', rows)
        without = self.post(action="check", drop_exception="p0", **fields).text
        self.assertIn('name="waf_patch_exceptions" value=""', without)
        self.assertIn("942100", without.split('name="waf_exceptions" value="', 1)[1][:80])
        self.assertEqual(self.saved, [])

    def test_the_group_opens_when_the_waf_page_sent_the_person(self) -> None:
        document = stored("waf:\n  mode: log\n")
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(document, VERSIONS)]
            ),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[STATUS]),
        ):
            sent = self.editor().get("/proxies/alpha/shop/edit?open=waf").text
            plain = self.editor().get("/proxies/alpha/shop/edit").text

        def opened(text: str) -> bool:
            head = text.split('<span class="form-group-title">WAF</span>', 1)[0]
            return head.rsplit("<details", 1)[1].split(">", 1)[0].split().count("open") == 1

        self.assertTrue(opened(sent))
        self.assertFalse(opened(plain))

    def test_a_save_keeps_the_exceptions_the_page_carried(self) -> None:
        client = self.editor()
        carried = json.dumps([EXCEPTION])
        with (
            mock.patch(
                "haprion_ui.db.cluster_objects", return_value=[objects_with(SHOP, VERSIONS)]
            ),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[STATUS]),
        ):
            self.submit(
                client,
                "/proxies/alpha/shop/edit",
                action="save",
                waf_mode="log",
                waf_engine_error="allow",
                waf_paranoia="1",
                waf_exceptions=carried,
            )
        saved = yaml.safe_load(self.saved[-1]["yaml"])
        self.assertEqual(saved["waf"]["exceptions"], [EXCEPTION])


if __name__ == "__main__":
    unittest.main()


class WhomThePublishedWafOnlyLogs(unittest.TestCase):
    """What *Needs attention* reads: the published object, and only where it blocks others."""

    def test_only_a_published_list_beside_a_protection_that_blocks(self) -> None:
        for block, found in (
            ("waf:\n  mode: block\n  log_only_from: [office]\n", {("alpha", "shop"): ("office",)}),
            ("waf:\n  mode: log\n  log_only_from: [office]\n", {}),
            ("waf:\n  mode: block\n  log_only_from: 7\n", {}),
            ("waf:\n  mode: block\n", {}),
        ):
            with self.subTest(block):
                rows = [objects_with(stored(block), VERSIONS)]
                self.assertEqual(waf_work.log_only(rows, None, ("alpha",)), found)
                self.assertEqual(waf_work.log_only(rows, None, ("beta",)), {})


class WhatBecameOfTheRequestsACardCounts(unittest.TestCase):
    def test_logged_ones_are_not_called_blocked(self) -> None:
        for settings, said in (
            ("  mode: block\n", "Blocked"),
            ("  mode: block\n  log_only_from: [office]\n", "Blocked or only logged"),
            (
                "  mode: 'off'\n  virtual_patching: block\n  log_only_from: [office]\n",
                "Blocked or only logged",
            ),
            ("  mode: log\n  log_only_from: [office]\n", "Would have blocked"),
        ):
            with self.subTest(settings):
                document = stored(f"waf:\n{settings}")
                mode, patching = waf.object_modes(document)
                card = waf.ObjectFindings(
                    cluster="alpha",
                    name="shop",
                    mode=mode,
                    virtual_patching=patching,
                    judged=5,
                    clients=1,
                    findings=(),
                    edit_href="",
                    spares=waf.object_spares(document),
                )
                self.assertEqual(card.verdict, said)


class TheFindingDot(unittest.TestCase):
    """A finding's dot is the rule's severity; an exception's is grey, the severity in its title."""

    def dot(self, **extra: Any) -> str:
        macro = TEMPLATES.env.get_template("_waf-finding.html").module.finding_what  # type: ignore[attr-defined]
        return str(macro("SQL injection", "", "critical", "q on /search", **extra))

    def test_a_finding_is_drawn_in_its_severity(self) -> None:
        self.assertIn('class="status-dot status-critical" title="Critical"', self.dot())

    def test_an_exception_is_grey_and_keeps_the_severity_as_hover_text(self) -> None:
        self.assertIn('class="status-dot status-unknown" title="Critical"', self.dot(decided=True))

    def test_an_exception_for_a_patch_is_named_by_its_cve_alone(self) -> None:
        """Beside *Covered*, the kind and the CVE did not fit the column at 1280 px (26-12-22)."""

        cve = ("CVE-2026-0001",)
        finding = self.dot(cves=cve)
        self.assertIn(">SQL injection</span>", finding)
        self.assertIn(">CVE-2026-0001</span>", finding)
        exception = self.dot(decided=True, cves=cve, covered_by="every path")
        self.assertNotIn(">SQL injection</span>", exception)
        self.assertIn(">CVE-2026-0001</span>", exception)
        self.assertIn(">Covered</span>", exception)
        # A patch without a CVE keeps the kind: nothing else says what it is.
        self.assertIn(">SQL injection</span>", self.dot(decided=True))
