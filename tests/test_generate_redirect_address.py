"""Every redirect address the generator writes is written by one rule (review 26-12-15, N-1).

A redirect location is a log-format string: unquoted, a `#` starts a comment and
a `%` starts an expression (the configuration then does not load). A route's
address was quoted with `%` doubled; the unknown-host answer's was not.
"""

from __future__ import annotations

import inspect
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from haprion import generate as generator
from haprion.config import UnknownHost, Vip
from haprion.generate import generate
from haprion.proxy_model import load_proxy
from tests.test_proxy_model import MINIMAL

VIPS = {"main": Vip(name="main", address="192.0.2.1")}
ADDRESS = "https://example.com/a%41#f"


def fallback_lines(address: str) -> list[str]:
    layer = generate(
        [load_proxy("shop", MINIMAL)],
        vips=VIPS,
        default_vip="main",
        unknown_host=UnknownHost(redirect=address),
    )
    return [
        line
        for text in layer.configuration.values()
        for line in text.splitlines()
        if "redirect location" in line
    ]


class EveryRedirectAddressIsWrittenByOneRule(unittest.TestCase):
    def test_the_generator_has_one_place_that_writes_an_address(self) -> None:
        # The writers of a redirect: a route's (`_redirect_rules`), the unknown-host answer
        # (`_fallback`), and `redirect scheme https`, which carries no address of the model's.
        source = inspect.getsource(generator)
        written = [
            line
            for line in source.splitlines()
            if re.search(r'return .*f"[^"]*redirect (location|prefix|scheme)', line)
            or re.search(r'^\s+f?"[^"]*redirect (location|prefix|scheme)', line)
        ]
        self.assertEqual(len(written), 2, written)
        self.assertEqual(len([line for line in written if "redirect location" in line]), 1)
        self.assertIn(
            "_header_value(address)", inspect.getsource(generator._redirect_location_rule)
        )

    def test_the_unknown_host_answer_is_quoted_with_percent_doubled(self) -> None:
        self.assertEqual(
            fallback_lines(ADDRESS),
            ["    http-request redirect location 'https://example.com/a%%41#f' code 301"],
        )

    @unittest.skipUnless(shutil.which("haproxy"), "haproxy is not installed here")
    def test_haproxy_loads_it(self) -> None:
        binary = shutil.which("haproxy")
        assert binary is not None
        lines = generator._fallback(VIPS["main"], "http", UnknownHost(redirect=ADDRESS))
        text = "\n".join(
            [
                "global",
                "    log stderr format raw local0",
                "defaults",
                "    mode http",
                "    timeout connect 1s",
                "    timeout client 1s",
                "    timeout server 1s",
                "frontend f",
                "    bind 127.0.0.1:18080",
                f"    default_backend {generator._fallback_name(VIPS['main'], 'http')}",
                *lines,
                "",
            ]
        )
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "haproxy.cfg"
            path.write_text(text)
            checked = subprocess.run(
                [binary, "-c", "-f", str(path)], capture_output=True, text=True, check=False
            )
        self.assertEqual(checked.returncode, 0, checked.stderr)


if __name__ == "__main__":
    unittest.main()
