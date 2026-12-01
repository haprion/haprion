"""The quick start's first certificate answers for its first proxy's name (review 26-12-01, O2).

Step 5 offered `www.example.com` and step 6 named `shop.example.com` under
that certificate: followed as written with a certificate for one name, the
first publish was refused by the generator's own coverage check. The names
are read from the page and held to the check the publish makes.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from haprion.generate import covers

QUICKSTART = Path(__file__).resolve().parents[1] / "docs" / "quickstart.md"


class TheExampleNamesAgree(unittest.TestCase):
    def test_both_certificates_step_5_offers_cover_the_hostname_step_6_gives(self) -> None:
        text = QUICKSTART.read_text()
        certificate = re.search(
            r"enter the domain \(for example `([^`]+)`, or `([^`]+)` for a wildcard\)", text
        )
        proxy = re.search(
            r"\| Hostnames \| the names the site answers to, for example `([^`]+)`", text
        )
        self.assertIsNotNone(certificate, "step 5's example names moved")
        self.assertIsNotNone(proxy, "step 6's example hostname moved")
        single, wildcard = certificate.groups() if certificate else ("", "")
        hostname = proxy.group(1) if proxy else ""
        for name in (single, wildcard):
            with self.subTest(certificate=name):
                self.assertTrue(covers(name, hostname), f"{name} does not answer for {hostname}")


if __name__ == "__main__":
    unittest.main()
