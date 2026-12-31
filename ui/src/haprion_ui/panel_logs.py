"""The parts of a log filter that another Logs page can use."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode, urlsplit

from fastapi import Request
from haprion import proxy_model

from haprion_ui import metrics, moments, view_choice
from haprion_ui.config import cluster_id_of
from haprion_ui.own_pages import own_page


def way_back(request: Request) -> dict[str, str]:
    if view_choice.drawn(request) != view_choice.PANEL:
        return {}
    raw = request.query_params.get("back", "")
    back = own_page(request, raw) if len(raw) <= 512 and "//" not in raw else None
    return {"back": back} if back and len(back) <= 512 else {}


def _label(back: str) -> str:
    """The proxy the way back leads to, by its name; any other page is only *Back*."""

    parts = urlsplit(back).path.split("/")
    return parts[3] if len(parts) == 4 and parts[1] == "panel" else "Back"


def links(
    request: Request, section: str, marked: metrics.Selection | None = None
) -> dict[str, str]:
    query = request.query_params
    cluster = cluster_id_of(request.path_params.get("cluster", query.get("cluster", "")))
    name = query.get("object", "")
    proxy = name if cluster and proxy_model.NAME.fullmatch(name) else ""
    back = way_back(request)
    common = {"cluster": cluster} if cluster else {}
    times: dict[str, str] = {}
    marks: dict[str, str] = {}
    path = f"/clusters/{cluster}/metrics" if cluster else "/metrics"
    now = datetime.now(UTC)
    if section == "metrics":
        if marked and marked.since and marked.until:
            times["from"] = moments.picked(metrics.shown(marked.since))
            # The last bucket may still be filling.
            end = min(marked.until - timedelta(seconds=1), now)
            times["to"] = moments.picked(metrics.shown(end))
    else:
        # Logs use local minutes. A chart marks buckets by Unix time.
        earliest = now
        for key in ("from", "to"):
            value = query.get(key, "")
            if len(value) != 14:
                continue
            try:
                at = metrics.wall(datetime.strptime(value, moments.PICKED)).astimezone(UTC)
            except ValueError:
                continue
            times[key] = value
            if now - metrics.WINDOWS[-1].span <= at <= now:
                marks[key] = str(int(at.timestamp()))
                earliest = min(earliest, at)
        if marks:
            marks["traffic"] = next(w.key for w in metrics.WINDOWS if now - w.span <= earliest)

    def address(page: str, fields: dict[str, str]) -> str:
        return page + ("?" + urlencode(fields) if fields else "")

    events = common | times | back
    requests = events | ({"object": proxy} if proxy else {})
    return {
        "logs": address("/logs", requests),
        "waf": address("/waf", ({"view": "requests"} if times or proxy else {}) | requests),
        "metrics": address(path, marks | back),
        "jobs": address("/jobs", ({"view": "nodes"} if common or times else {}) | events),
        "back": back.get("back", ""),
        "label": _label(back.get("back", "")),
        "proxy": f"/panel/{cluster}/{proxy}" if proxy else "",
        "name": proxy,
    }
