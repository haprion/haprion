"""What certbot said, as a job's diagnostics, the renewal's journal and an error show it."""

from __future__ import annotations

import re

#
# The Hostinger plugin sets its own logger to DEBUG on standard output when it is
# imported, and certbot imports every installed plugin on every run: three lines
# in each run's output, whichever DNS service is used, and `-q` does not stop
# them (certbot-dns-hostinger 0.1.3; 0.2.0.dev1 does the same, 26-12-22). Its
# warnings and errors are kept, and certbot's own log keeps every line.
#
CHATTER = re.compile(
    r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} - certbot_dns_hostinger[\w.]* - (?:DEBUG|INFO) - .*\n?",
    re.MULTILINE,
)


def said(stdout: str | None, stderr: str | None) -> str:
    """Both streams as one text, without the lines a plugin prints on every run."""

    #
    # Each stream by itself: a last line without a line break would otherwise
    # take the other stream's first line with it.
    #
    return "".join(CHATTER.sub("", stream or "") for stream in (stdout, stderr)).strip()
