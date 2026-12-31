"""Refusals name the character without changing what each field accepts."""

import ast
import re
import unittest
from collections.abc import Callable
from pathlib import Path

from haprion import (
    blocklists,
    bmc_targets,
    cert_export,
    cluster_definition,
    cluster_settings,
    config,
    generate,
    ndes_profiles,
    node_enrollment,
    path_lists,
    path_test,
    proxy_model,
    version_history,
)

# Measured on af8f9af43. The second column lists the characters refused.
BELL = "\x07"
BREAKS = "\x85\u2028"
ALL = BELL + BREAKS + "\xa0\u200b"
FIELDS: dict[str, tuple[Callable[[str], object], str]] = {
    "blocklist": (
        lambda s: blocklists.definition(
            name="alpha", url="https://example.com/list", every_hours=24, description=s
        ),
        ALL,
    ),
    "profile": (lambda s: cluster_settings._description(s, "description"), ALL),
    "display": (
        lambda s: cluster_definition.check_name("alpha", display_name=s, vip="192.0.2.1"),
        BELL,
    ),
    "advanced": (
        lambda s: proxy_model._advanced(
            "# " + s + "\nhttp-request deny", "alpha", "http", rate_limit=False, handwritten=True
        ),
        BELL,
    ),
    "by": (lambda s: proxy_model._waf_exception({"rule": 942100, "by": s}, "exception"), BELL),
    "note": (lambda s: proxy_model._note(s, "note"), BELL),
    "trailer": (version_history.trailer_name, ALL),
    "comment": (version_history.comment_problem, BELL + BREAKS),
    "BMC target": (
        lambda s: config.bmc_target(
            {"address": "example.com", "fingerprint_sha256": "a" * 64, "username": s}, "bmc"
        ),
        ALL,
    ),
    "BMC account": (lambda s: bmc_targets.check_account(s, "example"), ALL),
    "path": (lambda s: path_test.checked_target("/" + s), BELL + BREAKS + "\xa0"),
    "description": (path_lists.checked_description, BELL),
    "lines": (path_lists.lines, BREAKS),
    "endpoint": (lambda s: ndes_profiles.check_endpoint("https://example.com/" + s), ALL),
    "generator": (lambda s: generate._refuse_control_characters(s, "alpha"), BELL),
}


def problem(check: Callable[[str], object], value: str) -> str | None:
    try:
        answer = check(value)
    except (ValueError, node_enrollment.EnrollmentError, bmc_targets.TargetError) as exc:
        return str(exc)
    return answer if check is version_history.comment_problem and isinstance(answer, str) else None


class TestUnseen(unittest.TestCase):
    maxDiff = None

    def test_fields(self) -> None:
        for name, (check, refused) in FIELDS.items():
            for char in ALL:
                with self.subTest(field=name, char=char):
                    message = problem(check, "a" + char + "b")
                    if char in refused:
                        self.assertIn(f"U+{ord(char):04X}", message or "")
                    else:
                        self.assertIsNone(message)

    def test_other_reasons(self) -> None:
        for name, value in [
            ("display", ""),
            ("display", "a" * 80 + BELL),
            ("by", "a" * 80 + BELL),
            ("BMC target", "a" * 256 + BELL),
            ("BMC account", "a" * 256 + BELL),
            ("path", "a b"),
            ("endpoint", "é"),
            ("endpoint", "?q=" + BELL),
            ("trailer", " alpha"),
        ]:
            with self.subTest(field=name, value=value):
                message = problem(FIELDS[name][0], value)
                self.assertIsNotNone(message)
                self.assertNotIn("U+", message or "")

    def test_secret(self) -> None:
        with self.assertRaises(bmc_targets.TargetError) as raised:
            bmc_targets.check_account("alpha", "a\x07b")
        self.assertNotIn("U+", str(raised.exception))
        with self.assertRaises(cert_export.ExportError) as refused:
            cert_export.check_password("pkcs12", "example\x07password")
        self.assertNotIn("U+", str(refused.exception))

    def test_inventory(self) -> None:
        root = Path(__file__).resolve().parents[1]
        found = []
        for folder in ("src/haprion", "ui/src/haprion_ui"):
            for path in (root / folder).rglob("*.py"):
                relative = str(path.relative_to(root))
                if relative == "src/haprion/unseen.py":
                    continue
                for node in ast.walk(ast.parse(path.read_bytes())):
                    if isinstance(node, ast.Call):
                        name = ast.unparse(node.func)
                        if name.endswith(".isprintable") or name == "unicodedata.category":
                            found.append((relative, ast.unparse(node)))
                    elif isinstance(node, ast.Compare):
                        terms = [node.left, *node.comparators]
                        if any(
                            isinstance(t, ast.Call) and ast.unparse(t.func) == "ord" for t in terms
                        ) and any(
                            isinstance(t, ast.Constant) and isinstance(t.value, int) for t in terms
                        ):
                            found.append((relative, ast.unparse(node)))
                    elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                        pattern = (
                            node.value
                            if isinstance(node.value, str)
                            else node.value.decode("latin1")
                        )
                        if re.search(
                            r"\[[^\]]*(?:\\[xu]0*(?:[01][0-9a-f]|7f|[89][0-9a-f])|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f])[^\]]*\]",
                            pattern,
                            re.I,
                        ):
                            found.append((relative, pattern))
        self.assertCountEqual(found, EXEMPT.keys())


EXEMPT = {
    (
        "src/haprion/vpatch_store.py",
        "value.isprintable()",
    ): "The answer says which characters a URL may hold.",
    ("src/haprion/cert_export.py", "password.isprintable()"): "Export passwords are secret.",
    ("src/haprion/bmc_targets.py", "password.isprintable()"): "BMC passwords are secret.",
    (
        "src/haprion/candidate_validation.py",
        "unicodedata.category(character)",
    ): "The generator chose the file name.",
    ("src/haprion/state_backup.py", "character.isprintable()"): "Replaces characters for display.",
    ("src/haprion/status_collect.py", "c.isprintable()"): "Replaces characters for display.",
    ("src/haprion/health_probe.py", "value.isprintable()"): "Omits unreadable output.",
    (
        "src/haprion/cli/deploy_helper.py",
        r"[\x00-\x08\x0b-\x1f\x7f-\x9f]",
    ): "Escapes characters for display.",
    (
        "ui/src/haprion_ui/own_pages.py",
        "address.isprintable()",
    ): "Such an address is no page, and nothing is said about it.",
    (
        "ui/src/haprion_ui/own_pages.py",
        "path.isprintable()",
    ): "Such an address is no page, and nothing is said about it.",
}
