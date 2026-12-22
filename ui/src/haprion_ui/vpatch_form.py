"""*Settings → Virtual patching*: how often the patches are fetched, and what the manager has (B628).

Whether they are fetched is the feature's own switch, and how often is kept
with it (`feature_switch.remembered`), so the row says what this installation
wants and root's file says what it does. The two are written by one job,
`vpatch_apply`, and can drift apart like a list and its file: a database from
an older dump, a job that did not finish. The poller reads root's side, and
the card says *Not applied* where they differ.

The pages, the switch and `haprion-settings` all go through here.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC
from typing import Any
from uuid import UUID

from haprion import vpatch_store
from haprion.digits import is_digits
from haprion.proxy_model import ModelError, dump_document, load_proxy, read_document

from haprion_ui import db, features, moments, objects, refusals
from haprion_ui import jobs as queue
from haprion_ui.blocklist_form import NOT_APPLIED, FormProblem

OPERATION = "vpatch_apply"
CARD = "/settings#virtual-patching"
SOURCE = "CrowdSec Hub"
HTTP_PROTOCOLS = ("http", "https")
NOTHING_HELD = "No version of the virtual patches is waiting to be accepted."


def every_hours(switch: db.FeatureSwitch | None) -> int:
    """How often this installation wants the patches fetched; the default before anybody chose."""

    kept = switch.remembered.get("every_hours") if switch is not None else None
    return (
        kept
        if isinstance(kept, int) and kept in vpatch_store.FETCH_HOURS
        else vpatch_store.DEFAULT_HOURS
    )


# - the job ------------------------------------------------------------------


def queue_settings(
    connection: Any, *, enabled: bool, hours: int, actor: str, via: str, key: UUID
) -> db.Job:
    """Queue what the row says for root's file, in the caller's transaction."""

    return _queue(
        connection, {"enabled": enabled, "every_hours": hours}, actor=actor, via=via, key=key
    )


def _queue(
    connection: Any, payload: Mapping[str, Any], *, actor: str, via: str, key: UUID
) -> db.Job:
    try:
        job = db.queue_job(
            connection, operation=OPERATION, cluster=None, payload=payload, idempotency_key=key
        )
    except db.CertificateBusy as busy:
        connection.rollback()
        raise FormProblem(refusals.conflict_sentence(busy), code="operation_locked") from None
    db.record_audit_event(
        connection,
        actor=actor,
        action="queue_job",
        cluster=None,
        request_id=job.request_id,
        detail={"operation": OPERATION, "job": job.id, "via": via, **payload},
    )
    return job


def keep_interval(connection: Any, switch: db.FeatureSwitch, hours: object, *, actor: str) -> int:
    """How often, kept with the switch and applied by no job: the caller queues one."""

    try:
        wanted = vpatch_store.checked_settings(switch.enabled, hours).every_hours
    except vpatch_store.StoreError as exc:
        raise FormProblem(f"{exc}.") from None
    db.set_feature_remembered(
        connection,
        name=features.VIRTUAL_PATCHING,
        remembered={**switch.remembered, "every_hours": wanted},
        actor=actor,
    )
    return wanted


def save(
    connection: Any, switch: db.FeatureSwitch, hours: object, *, actor: str, via: str, key: UUID
) -> db.Job:
    """*Fetch every*, kept with the switch and applied by one job."""

    wanted = keep_interval(connection, switch, hours, actor=actor)
    return queue_settings(
        connection, enabled=switch.enabled, hours=wanted, actor=actor, via=via, key=key
    )


def accept(connection: Any, held_at: str, *, actor: str, via: str, key: UUID) -> db.Job:
    """*Accept*: the version held at `held_at` is sent, if it is still the one held."""

    try:
        vpatch_store.check_time(held_at)
    except vpatch_store.StoreError:
        raise FormProblem("That is not the time a version was held.") from None
    return _queue(connection, {"accept": held_at}, actor=actor, via=via, key=key)


def held_time(state: db.VpatchState | None) -> str:
    """The time a held version is accepted by; empty while none is."""

    if state is None or state.held_at is None:
        return ""
    return state.held_at.astimezone(UTC).isoformat()


# - in step with the manager -------------------------------------------------


def in_step(*, enabled: bool, hours: int, state: db.VpatchState | None, job: db.Job | None) -> bool:
    """Whether root's file says what the row does.

    Before the poller's first reading nothing is known and nothing is said. A
    reading made before the newest apply finished is older than the change.
    How often is of no matter while nothing is fetched.
    """

    if state is None:
        return True
    if state.enabled == enabled and (not enabled or state.every_hours == hours):
        return True
    return (
        job is not None
        and job.state == "done"
        and job.payload.get("enabled") == enabled
        and job.payload.get("every_hours") == hours
        and job.finished_at is not None
        and state.seen_at < job.finished_at
    )


# - which proxies ------------------------------------------------------------


def patching(name: str, document: str) -> str:
    """How virtual patching stands in this document: `off`, `log`, `block`, or "" where it cannot be."""

    try:
        proxy = load_proxy(name, document.encode())
    except (ModelError, UnicodeError):
        return ""
    if proxy.listen.protocol not in HTTP_PROTOCOLS:
        return ""
    return proxy.waf.virtual_patching if proxy.waf is not None else "off"


def users(connection: Any) -> dict[str, tuple[str, ...]]:
    """The objects virtual patching looks at, per cluster: published, saved changes and drafts."""

    found: dict[str, set[str]] = {}

    def note(cluster: str, name: str, document: str) -> None:
        if patching(name, document) in ("log", "block"):
            found.setdefault(cluster, set()).add(name)

    readings = db.cluster_objects(connection)
    for reading in readings:
        if objects.was_read(reading):
            for view in objects.cluster_object_views(reading):
                note(reading.cluster, view.name, view.document)
    for draft in db.live_drafts(connection, sorted({r.cluster for r in readings})):
        note(draft.cluster, draft.object_id, draft.yaml)
    return {cluster: tuple(sorted(names)) for cluster, names in sorted(found.items())}


def in_use_sentence(used: Mapping[str, Iterable[str]]) -> str:
    names = [f"{cluster}/{name}" for cluster, held in used.items() for name in held]
    shown = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
    return f"Virtual patching is on for {shown}. Turn it off there first."


# - the card -----------------------------------------------------------------


@dataclass(frozen=True)
class Card:
    """The card's one row."""

    every: str
    rules: str
    used_by: str
    fetched: str
    fetched_tone: str
    """`""`, `muted` or `warning`."""
    fetched_title: str
    status: str
    """What a job is doing, that it failed, or that a version is held; `""` otherwise."""
    status_tone: str
    job_href: str
    button: str
    """`apply_again`, `accept` or `""`."""
    held_at: str


def figure(count: int) -> str:
    return f"{count:,}".replace(",", " ")


def _fetched(state: db.VpatchState | None) -> tuple[str, str, str]:
    if state is None or state.attempted_at is None:
        return "Not fetched yet", "muted", ""
    if state.failed_at is None or state.failed_at != state.attempted_at:
        return moments.moment(state.fetched_at or state.attempted_at), "", ""
    title = f"Failed {moments.moment(state.failed_at)}: {state.error}"
    if state.fetched_at is None:
        return "Failed · never fetched", "warning", title
    since = "new rules not taken" if state.failure == "rules" else "not reached since"
    return f"{moments.moment(state.fetched_at)} · {since}", "warning", title


def _job_status(
    job: db.Job | None, *, enabled: bool, hours: int, writes: bool
) -> tuple[str, str, str]:
    if job is None:
        return "", "", ""
    if job.state in {"pending", "running"}:
        busy = queue.busy_with(job, writes=writes)
        if not busy.working:
            return busy.label, busy.tone, f"/jobs/{job.id}"
        return "Applying", "info", f"/jobs/{job.id}"
    if job.state == "done":
        return "", "", ""
    if "accept" in job.payload:
        return "Accept failed", "critical", f"/jobs/{job.id}"
    if job.payload.get("enabled") == enabled and job.payload.get("every_hours") == hours:
        return "Apply failed", "critical", f"/jobs/{job.id}"
    return "", "", ""


def card(
    switch: db.FeatureSwitch | None,
    state: db.VpatchState | None,
    applied: Iterable[db.Job],
    used: Mapping[str, Iterable[str]],
    *,
    writes: bool,
) -> Card | None:
    """The row, or None while the feature is off and the manager's file agrees.

    `applied` is the `vpatch_apply` jobs, newest first: the newest of them all
    for what is going on, and the newest that carried the settings for whether
    the manager's file can already be the row's.
    """

    if switch is None:
        return None
    jobs = list(applied)
    hours = every_hours(switch)
    settings_job = next((job for job in jobs if "enabled" in job.payload), None)
    status, tone, href = _job_status(
        jobs[0] if jobs else None, enabled=switch.enabled, hours=hours, writes=writes
    )
    button = "apply_again" if status == "Apply failed" else ""
    if not status and not in_step(
        enabled=switch.enabled, hours=hours, state=state, job=settings_job
    ):
        status, tone, button = NOT_APPLIED, "warning", "apply_again"
    if not switch.enabled and not status:
        return None
    held_at = held_time(state)
    if state is not None and held_at and status in {"", "Accept failed"}:
        newest = jobs[0] if jobs else None
        if (
            newest is not None
            and newest.state == "done"
            and accepts(newest, held_at)
            and newest.finished_at is not None
            and state.seen_at < newest.finished_at
        ):
            # Accepted, and the pass that sends it has not been read yet.
            status, tone = "Accepted", "info"
        else:
            button = "accept"
            if not status:
                status, tone = f"New rules held · {figure(state.held_patches)}", "warning"
    fetched, fetched_tone, title = _fetched(state)
    count = sum(len(tuple(names)) for names in used.values())
    return Card(
        every=f"{hours} h",
        rules=figure(state.patches) if state is not None and state.taken_at is not None else "",
        used_by=f"{count} prox{'y' if count == 1 else 'ies'}" if count else "",
        fetched=fetched,
        fetched_tone=fetched_tone,
        fetched_title=title,
        status=status,
        status_tone=tone,
        job_href=href,
        button=button if writes else "",
        held_at=held_at if button == "accept" else "",
    )


def accepts(job: db.Job, held_at: str) -> bool:
    """Whether this job accepted the version held at that time."""

    asked = job.payload.get("accept")
    return bool(held_at) and isinstance(asked, str) and vpatch_store.same_moment(asked, held_at)


def detail(state: db.VpatchState | None, *, on: bool, missing: str) -> str:
    """What the feature's row says beside its switch."""

    if missing:
        return missing
    if not on:
        return ""
    if state is None or state.taken_at is None:
        return f"Not fetched yet · {SOURCE}"
    return f"{figure(state.patches)} rules · {SOURCE}"


# - the list of patches ------------------------------------------------------


@dataclass(frozen=True)
class RuleRow:
    cves: str
    product: str
    stops: str
    changed: str


def rule_rows(rules: Iterable[db.VpatchRule], asked: str) -> list[RuleRow]:
    """The patches that name what was asked for, the newest CVE first; those without a CVE last."""

    words = asked.casefold().split()
    found: list[tuple[tuple[Any, ...], RuleRow]] = []
    for rule in rules:
        product, _dash, stops = rule.label.partition(" - ")
        said = " ".join((rule.name, rule.label, rule.description, *rule.cves)).casefold()
        if not all(word in said for word in words):
            continue
        row = RuleRow(
            cves=", ".join(rule.cves),
            product=product,
            stops=stops or rule.description,
            changed=moments.day(rule.changed_at) if rule.changed_at else "",
        )
        found.append(((not rule.cves, *_cve_order(rule.cves), product.casefold(), rule.name), row))
    return [row for _key, row in sorted(found, key=lambda pair: pair[0])]


def _cve_order(cves: Iterable[str]) -> tuple[int, int]:
    """Newest first: the year and the number of the newest CVE, negated."""

    numbers = [(0, 0)]
    for cve in cves:
        parts = cve.split("-")
        if len(parts) == 3 and is_digits(parts[1]) and is_digits(parts[2]):
            numbers.append((-int(parts[1]), -int(parts[2])))
    return min(numbers)


# - Add to proxies -----------------------------------------------------------


def with_patching(name: str, document: str) -> str:
    """The object's document with virtual patching on; unchanged where it is on or cannot be.

    It starts where the rule set stands (B628): blocking where CRS blocks, and
    only looking everywhere else - a new protection starts by looking, as a
    blocklist does (B227).
    """

    if patching(name, document) != "off":
        return document
    data: dict[str, Any] = dict(read_document(name, document.encode()))
    waf = data.get("waf")
    crs_blocks = isinstance(waf, dict) and waf.get("mode", "log") == "block"
    data["waf"] = {
        **(waf if isinstance(waf, dict) else {"mode": "off"}),
        "virtual_patching": "block" if crs_blocks else "log",
    }
    return dump_document(data)


@dataclass(frozen=True)
class Reach:
    """One cluster on *Add to proxies*: its http and https proxies, and how many have it."""

    cluster: str
    proxies: int
    named: int


def reach(connection: Any) -> dict[str, Reach]:
    used = users(connection)
    found: dict[str, Reach] = {}
    for reading in db.cluster_objects(connection):
        if not objects.was_read(reading):
            continue
        proxies = {
            view.name
            for view in objects.cluster_object_views(reading)
            if view.protocol in HTTP_PROTOCOLS
        }
        found[reading.cluster] = Reach(
            reading.cluster, len(proxies), len(proxies & set(used.get(reading.cluster, ())))
        )
    return found
