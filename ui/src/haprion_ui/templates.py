"""The page templates and what every one of them can read (K01, review 2026-10-28).

One Jinja environment for the whole interface: the globals and filters the
layout and the pages use, the static assets' cache token, the release in the
header, and the theme and clock read from the browser's cookies. Each page
renders through `TEMPLATES`; its render time is counted (`timing`).
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import Request
from fastapi.templating import Jinja2Templates
from haprion import file_state
from haprion.proxy_model import DEFAULT_RULE_BLOCK_FOR, WAF_APPLICATIONS
from markupsafe import Markup, escape
from starlette.templating import _TemplateResponse

from haprion_ui import (
    certificates,
    cluster_identity,
    features,
    health,
    metrics,
    moments,
    oidc_web,
    proxies,
    timing,
    traffic_logs,
    update_check,
    waf,
)
from haprion_ui.form_groups import (
    GROUPS,
    form_groups,
    pool_groups,
    uses_waf,
    waf_exception_count,
)
from haprion_ui.health_rows import health_rows
from haprion_ui.preview import pool_names


class TimedTemplates(Jinja2Templates):
    """Every page's template time counted as such (`timing`)."""

    def TemplateResponse(self, *args: Any, **kwargs: Any) -> _TemplateResponse:
        def render() -> _TemplateResponse:
            response: _TemplateResponse = Jinja2Templates.TemplateResponse(self, *args, **kwargs)
            return response

        return timing.rendered(render)


def _layout_context(request: Request) -> dict[str, Any]:
    """What the layout reads on every page, from the application rather than the page.

    Each page passed `management_writes` itself, and one that forgot drew a
    menu without Settings (review 2026-10-22, 2-9).
    """

    config = getattr(request.app.state, "config", None)
    return {} if config is None else {"management_writes": config.management_writes}


TEMPLATES = TimedTemplates(
    directory=str(Path(__file__).parent / "templates"), context_processors=[_layout_context]
)

STATIC_DIRECTORY = Path(__file__).parent / "static"


def asset_token(directory: Path = STATIC_DIRECTORY) -> str:
    """A short token that changes whenever a local asset does.

    Without it a stylesheet change is invisible until every reader empties a
    cache they have no reason to suspect - and worse, it is invisible
    *selectively*: the new markup arrives with the old CSS, which looks like a
    layout bug in the new page rather than like a stale file. That happened
    once; this is the fix that keeps it from happening again.

    Computed from size and modification time rather than from file contents:
    a release is a fresh directory of files, so the two move together, and this
    reads no bytes on a path that runs at startup.
    """

    digest = hashlib.sha256()
    try:
        for path in sorted(directory.iterdir()):
            if file_state.is_file(path):
                stat = path.stat()
                digest.update(f"{path.name}:{stat.st_size}:{stat.st_mtime_ns}".encode())
    except OSError:
        # A missing static directory is a deployment fault that the mount will
        # report; it must not stop a page from rendering its own diagnosis.
        return "0"
    return digest.hexdigest()[:12]


def release_label(prefix: str | None = None) -> tuple[str, str]:
    """The version beside the name in the header, and the release it runs from.

    The release is the directory the environment lives in,
    `/opt/haprion-ui/releases/<id>/venv`, reached through `current`; anywhere
    else - a checkout, the tests - there is no release, and the version says it.
    """

    version = f"v{importlib.metadata.version('haprion-ui')}"
    release = Path(prefix or sys.prefix).resolve().parent
    return version, release.name if release.parent.name == "releases" else version


#
# Resolved once, at import. The files cannot change under a running release -
# a release directory is read-only and a new one is a new process.
#
TEMPLATES.env.globals["asset_token"] = asset_token()
TEMPLATES.env.globals["release_version"], TEMPLATES.env.globals["release_id"] = release_label()
INSTALLED_VERSION = importlib.metadata.version("haprion-ui")
TEMPLATES.env.globals["update_available"] = update_check.header
TEMPLATES.env.globals["new_request_key"] = lambda: str(uuid4())
#
# HAProxy's check codes as sentences. A global rather than a field on the row:
# the rows come from the engine's own dataclass, which the CLI shares, and how
# a web page words something is not the engine's business.
#
TEMPLATES.env.globals["check_phrase"] = health.check_phrase
TEMPLATES.env.globals["form_groups"] = form_groups
TEMPLATES.env.globals["pool_groups"] = pool_groups
TEMPLATES.env.globals["uses_waf"] = uses_waf
TEMPLATES.env.globals["pool_names"] = pool_names
TEMPLATES.env.globals["default_rule_block_for"] = DEFAULT_RULE_BLOCK_FOR
TEMPLATES.env.globals["waf_exception_count"] = waf_exception_count
TEMPLATES.env.globals["waf_where"] = waf.where
#
# The applications the rule set has exclusions for (B569), as a person reads
# them, in the order they read them in.
#
TEMPLATES.env.globals["waf_applications"] = sorted(
    WAF_APPLICATIONS.items(), key=lambda item: item[1].lower()
)
TEMPLATES.env.globals["health_rows"] = health_rows
TEMPLATES.env.globals["feature_on"] = features.is_on
TEMPLATES.env.filters["accent_class"] = cluster_identity.accent_class
TEMPLATES.env.filters["cluster_accent"] = lambda cluster: cluster_identity.accent_class(
    cluster_identity.accent_index(cluster)
)
TEMPLATES.env.globals["through_provider"] = oidc_web.through_provider

#
# The theme is rendered into the document by the server, from a cookie the
# browser maintains. It has to be known before the first byte: a theme applied
# by script is applied after the first paint at the earliest, and between two
# documents the browser paints its own light canvas - a flash on every
# navigation, and every tab here is a full page load.
#
THEME_COOKIE = "haprion_ui_theme"
# The browser's IANA zone, written by zone.js; read, never set, by the server.
ZONE_COOKIE = "haprion_ui_zone"
THEMES = ("light", "dark")


def selected_theme(request: Request) -> str:
    """Return the requested theme, or the default for anything else.

    The value is written by client-side script and is therefore attacker
    controlled. It reaches an HTML attribute, so it is matched against the
    themes that exist rather than escaped and passed through.
    """
    theme = request.cookies.get(THEME_COOKIE, "")
    return theme if theme in THEMES else THEMES[0]


TEMPLATES.env.filters["selected_theme"] = selected_theme


def shown_at(moment: datetime) -> str:
    """One stored moment, in the clock the person reading it is holding.

    Times are stored and reasoned about in UTC everywhere, and the traffic card
    already prints them in the host's zone for the reason written beside
    `metrics.shown`: a page whose times cannot be lined up against `journalctl`
    or a deploy sends people to the wrong minute. The traffic log is the page
    most likely to be read beside a journal, so it uses the same clock and the
    same format rather than a second one.
    """

    return moments.moment(moment)


#
# A full moment, `yy-mm-dd hh:mm:ss`, as `moments.moment` writes it.
#
A_MOMENT = re.compile(r"\b\d{2}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\b")


def moments_whole(text: str) -> Markup:
    """`text` escaped, with each moment in it kept on one line.

    A sentence that ends in "(tried 26-10-29 06:00:00)" broke at the
    date's hyphen at 1280 (review 2026-10-29, round 3).
    """

    pieces: list[Markup] = []
    last = 0
    for found in A_MOMENT.finditer(text):
        pieces.append(escape(text[last : found.start()]))
        pieces.append(Markup('<span class="moment">{}</span>').format(found.group(0)))
        last = found.end()
    pieces.append(escape(text[last:]))
    return Markup("").join(pieces)


#
# What a traffic record's rule name is called where a person reads it: the whole
# label, and the short one for the request column, where a longer badge crowds
# the method and host out at 1280 px (measured 26-11-01). The name stays the one
# the node wrote in the title and the export; a rule with no entry here is shown
# as it is.
#
RULE_LABELS = {
    "waf-engine/interrupted": (
        "The client cancelled the request before the WAF had answered; nothing reached the server",
        "Cancelled",
    ),
    "vpatch": ("A virtual patch matched", "Virtual patch"),
    "waf-engine/virtual-patching": ("The virtual patching engine gave no answer", "waf-engine"),
}
#
# What the long label says depends on the mode too, where the two differ: a
# cancelled request in an object that refuses is closed before a byte reaches
# the server, but in a log-only object that allows engine errors it is passed
# on, uninspected (generate.py, `_waf_rules`; 26-11-02).
#
MODE_LABELS = {
    ("waf-engine/interrupted", "log"): (
        "The client cancelled the request before the WAF had answered; it was passed on uninspected"
    ),
    ("crs", "observe"): "Served; only an observed WAF level found something",
}
#
# A rule that decided nothing is drawn grey, not as a refusal (B434, 26-11-02):
# a cancelled request read as a WAF fault in red.
#
NEUTRAL_RULES = frozenset({"waf-engine/interrupted"})


def rule_label(name: str, short: bool = False, mode: str = "") -> str:
    """The label for a rule name, or the name itself where it has none."""

    if not short and (name, mode) in MODE_LABELS:
        return MODE_LABELS[(name, mode)]
    labels = RULE_LABELS.get(name)
    return name if labels is None else labels[1 if short else 0]


def rule_setting(rule: str, editable: bool) -> tuple[str, str] | None:
    """The link from a log row to the setting its rule answers to (B550): label, and path below the object.

    A path that starts with `/` is a page of its own: a blocklist's, where the
    address can be put under *Except* (26-12-25). A form group is offered to whoever may change the object; *Blocked
    addresses* is on the object page every role reads.
    """

    group = traffic_logs.rule_group(rule)
    if group == "blocked":
        return ("Blocked addresses", "#blocked")
    if not group or not editable:
        return None
    family, _, listed = rule.partition(":")[0].partition("/")
    if family == "deny-from" and listed:
        return ("Edit blocklist", f"/settings/blocklists/{listed}/edit")
    return (f"Edit {GROUPS[group].title}", f"/edit?open={group}")


def rule_tone(rule: str) -> str:
    """The badge colour for a traffic record's `name:mode` rule."""

    name, _, mode = rule.partition(":")
    if name in NEUTRAL_RULES:
        return "unknown"
    if mode == "observe":
        # Let through; only an observed WAF level found something (B557).
        return "info"
    return "critical" if mode == "deny" else "warning"


TEMPLATES.env.filters["shown_at"] = shown_at
TEMPLATES.env.globals["rule_label"] = rule_label
TEMPLATES.env.globals["rule_tone"] = rule_tone
TEMPLATES.env.globals["rule_action"] = traffic_logs.rule_action
TEMPLATES.env.globals["rule_setting"] = rule_setting
TEMPLATES.env.filters["moments_whole"] = moments_whole
TEMPLATES.env.filters["shown_day"] = moments.day
TEMPLATES.env.filters["shown_time"] = moments.time_of_day
TEMPLATES.env.filters["groupby_object"] = waf.by_object
TEMPLATES.env.filters["shown"] = metrics.shown
TEMPLATES.env.filters["certificate_order"] = lambda rows, sort: certificates.TABLE.ordered(
    rows, sort
)
TEMPLATES.env.filters["proxy_order"] = lambda rows, sort, lamps: proxies.TABLE.ordered(
    rows, sort, lamps
)
TEMPLATES.env.filters["proxy_page_link"] = proxies.page_link
TEMPLATES.env.globals["proxy_page_size"] = proxies.PAGE_SIZE
