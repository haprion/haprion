"""What certbot said is shown without the lines a plugin prints on every run."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from haprion import cert_delete, cert_issue, certbot_output

ROOT = Path(__file__).resolve().parents[1]
STAMP = "2026-12-22 09:28:37,301 - certbot_dns_hostinger._internal.dns_hostinger - "
# As certbot 5.12.1 printed them with certbot-dns-hostinger 0.1.3 installed.
CHATTER = (
    f"{STAMP}DEBUG - Hostinger DNS plugin logger configured at DEBUG level\n"
    f"{STAMP}INFO - Adding parser arguments\n"
    f"{STAMP}INFO - Parser arguments added\n"
)
KEPT = (
    f"{STAMP}WARNING - Error deleting existing records: 500\n",
    f"{STAMP}ERROR - Encountered error adding TXT record\n",
    "2026-12-22 09:28:37,301 - certbot_dns_other - INFO - Asked\n",
    "Failed to renew certificate example.com with error: No such authorization\n",
)


class WhatCertbotSaid(unittest.TestCase):
    def test_the_lines_of_every_run_are_left_out_and_all_others_stay(self) -> None:
        for line in KEPT:
            with self.subTest(line):
                self.assertEqual(certbot_output.said(CHATTER + line, CHATTER), line.strip())
                self.assertEqual(certbot_output.said(CHATTER, line), line.strip())
                self.assertEqual(certbot_output.said(CHATTER.strip(), line), line.strip())
        self.assertEqual(certbot_output.said(CHATTER, None), "")
        self.assertEqual(certbot_output.said(CHATTER.strip(), ""), "")

    def test_an_issuance_a_renewal_and_a_deletion(self) -> None:
        with tempfile.TemporaryDirectory() as scratch:
            certbot = Path(scratch) / "certbot"
            certbot.write_text(f"#!/bin/sh\ncat <<'EOF'\n{CHATTER}EOF\necho wrong >&2\nexit 1\n")
            certbot.chmod(0o755)
            answer = cert_issue.run_certbot([str(certbot)], {"PATH": "/usr/bin:/bin"})
            self.assertEqual((answer.returncode, answer.output), (1, "wrong"))
            self.assertEqual(cert_delete.run_certbot([str(certbot)]), (1, "wrong"))

    def test_every_run_of_certbot_is_shown_through_it(self) -> None:
        shown = {
            str(path.relative_to(ROOT / "src/haprion"))
            for path in (ROOT / "src/haprion").rglob("*.py")
            if "certbot_output.said(" in path.read_text()
        }
        self.assertEqual(shown, {"cert_issue.py", "cert_delete.py", "cli/cert_renew.py"})
        for name in shown:
            with self.subTest(name):
                text = (ROOT / "src/haprion" / name).read_text()
                self.assertIsNone(re.search(r'stdout or ""\) \+ \(completed', text))


if __name__ == "__main__":
    unittest.main()
