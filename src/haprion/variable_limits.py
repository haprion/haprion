"""A limit on HAProxy's variables, which would let refused requests through.

The access rules read the path from a variable, and the WAF engines' verdicts
and the name a refusal goes by are variables too. `tune.vars.*-max-size` in a
handwritten `global` caps what they may hold together. A value past the cap is
not stored, HAProxy says nothing, and the condition that reads it does not
match: with a cap of 4096 a path of 3.9 kB passed a rule on `/admin` (measured
on 3.4.11 and 3.5.2, 26-12-25). HAProxy has no cap unless `global` sets one.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from haprion.haproxy_sections import SECTIONS
from haprion.traffic_stream import GENERATED, node_order

#
# The four that count a request's own variables; `reqres` counts others, which
# the generator does not write. 0 is no limit. Measured, as above.
#
_LIMIT = re.compile(r"tune\.vars\.(?:global|proc|sess|txn)-max-size")


def problem(files: Mapping[str, bytes], *, cluster: str, config_path: str) -> str | None:
    """Why this release could let through what its rules refuse, if it could.

    Only a release whose generated configuration keeps a request's variables is
    held to it: a cluster written by hand alone is its owner's.
    """

    if not any(
        path.startswith(GENERATED) and path.endswith(".cfg") and b"set-var(txn." in content
        for path, content in files.items()
    ):
        return None
    lines = _limits(files)
    if not lines:
        return None
    written = "".join(f"      {line}\n" for line in lines)
    return (
        f"{cluster}: the handwritten `global` limits the memory of HAProxy's variables.\n"
        f"\n"
        f"  Fix it, then publish again:\n"
        f"    look in {config_path}/core/haproxy.cfg, and in core/conf.d and manual/conf.d\n"
        f"    remove from the `global` section:\n"
        f"{written}"
        f"\n"
        f"  Why this stops a publish: the access rules and the WAF keep what they read and\n"
        f"  decide in variables. One that does not fit is dropped without a word, and a\n"
        f"  request the rules refuse would be let through."
    )


def _limits(files: Mapping[str, bytes]) -> list[str]:
    """Each limit `global` sets on them, as `<keyword> <value>`, once."""

    found: list[str] = []
    for text in node_order(files):
        in_global = False
        for raw in text.splitlines():
            words = raw.split("#", 1)[0].split()
            if not words:
                continue
            if words[0] in SECTIONS:
                in_global = words[0] == "global"
                continue
            if in_global and _LIMIT.fullmatch(words[0]) and words[1:2] != ["0"]:
                line = " ".join(words[:2])
                if line not in found:
                    found.append(line)
    return found
