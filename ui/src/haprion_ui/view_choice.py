"""Which of the two ways of working is chosen: the classic pages or the panel (B641).

Both are complete and both stay. The choice is the browser's, as the theme is,
and decides where Haprion begins: the menu's first entry, the brand, a sign-in,
and the bare address when somebody types it. A link to a page leads to that
page whichever view is chosen.

The way over is a page of its own (`/view/<view>`) that sets the cookie as it
answers, so a change that was not made - the editor asked about unsaved work,
and the answer was to stay - leaves the choice as it was. Its address says the
panel's page, and the classic one is worked out from it.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from fastapi import Request, Response

from haprion_ui import panel
from haprion_ui.templates import TEMPLATES

COOKIE = "haprion_ui_view"
CLASSIC, PANEL = "classic", "panel"
VIEWS = (CLASSIC, PANEL)
#
# Pages of one proxy; `new` stands where a proxy's name would.
#
OF_A_PROXY = ("edit", "remove")
NO_PROXY = "new"


def chosen(request: Request) -> str:
    """The view chosen, matched against those there are: the cookie is anybody's to write."""

    view = request.cookies.get(COOKIE, "")
    return view if view in VIEWS else CLASSIC


def remember(response: Response, view: str, *, secure: bool) -> None:
    """Keep the choice; what is written is one of the two words here, never what the address said."""

    response.set_cookie(
        COOKIE,
        PANEL if view == PANEL else CLASSIC,
        max_age=31536000,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )


def home(request: Request) -> str:
    return "/panel" if chosen(request) == PANEL else "/"


def typed(request: Request) -> bool:
    """Whether the bare address was typed or is a bookmark: a link in Haprion leads where it says."""

    return not request.query_params and request.headers.get("sec-fetch-site") == "none"


def classic_of(asked: panel.Asked) -> str:
    """The classic page of what the panel shows: the open proxy's own, or the dashboard."""

    return "/proxies/" + "/".join(asked.proxy) if asked.proxy else "/"


def panel_of(request: Request) -> panel.Asked:
    """The panel's page of what a classic page shows, with the state it was opened from where it has one."""

    back = panel.back_to(request.query_params.get("back", ""))
    if back is not None:
        return back
    parts = request.url.path.removeprefix("/proxies/").split("/")
    if (
        request.url.path.startswith("/proxies/")
        and len(parts) in (2, 3)
        and parts[1] != NO_PROXY
        and parts[2:] in ([], *([page] for page in OF_A_PROXY))
    ):
        return panel.back_to("/panel/" + "/".join(parts[:2])) or panel.Asked()
    return panel.Asked()


@dataclass(frozen=True, slots=True)
class Change:
    """The header's button: the other view, of the same thing."""

    view: str
    label: str
    href: str
    #
    # The panel's own address, which the browser adds its last filter to (view.js).
    #
    panel: str


def change(request: Request) -> Change:
    path = request.url.path
    if path == "/panel" or path.startswith("/panel/"):
        there = panel.back_to(path) or panel.Asked()
        view, label = CLASSIC, "Classic view"
    else:
        there, view, label = panel_of(request), PANEL, "Panel view"
    return Change(
        view, label, "/view/" + view + "?" + urlencode({"to": there.address}), there.address
    )


TEMPLATES.env.filters["chosen_view"] = chosen
TEMPLATES.env.globals["view_change"] = change
