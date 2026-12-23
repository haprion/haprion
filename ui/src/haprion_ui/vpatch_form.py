"""*Settings → Virtual patching*: the sources of the patches, and what the manager has (B628, B633).

Whether the patches are fetched is the feature's own switch, and the sources
are kept with it (`feature_switch.remembered`), so the row says what this
installation wants and root's file says what it does. The two are written by
one job, `vpatch_apply`, and can drift apart like a list and its file: a
database from an older dump, a job that did not finish. The poller reads
root's side, and a source's row says *Not applied* where they differ.

A source is of a kind the engine knows (`vpatch_store.KINDS`), each once: what
is fetched is read and converted for that kind, so its address can be changed
and no other list can be named.

The pages, the switch and `haprion-settings` all go through here.
"""

from __future__ import annotations

import urllib.parse
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from datetime import UTC
from typing import Any
from uuid import UUID

from haprion import vpatch_store
from haprion.digits import is_digits
from haprion.proxy_model import ModelError, dump_document, load_proxy, read_document
from haprion.vpatch_store import KIND, KINDS, Kind, Settings, Source

from haprion_ui import db, features, moments, objects, refusals
from haprion_ui import jobs as queue
from haprion_ui.blocklist_form import NOT_APPLIED, ONLY_ON_THE_MANAGER, FormProblem

OPERATION = "vpatch_apply"
CARD = "/settings#virtual-patching"
HTTP_PROTOCOLS = ("http", "https")
NOTHING_HELD = "No version of the virtual patches is waiting to be accepted."
CHANGED = "The source changed while this page was open."
GONE = "The source was removed while this page was open."
ONLY_ONE = "The only source stays. Turn virtual patching off under Features instead."


def sources(switch: db.FeatureSwitch | None) -> tuple[Source, ...]:
    """The sources this installation wants; the first one alone before anybody chose.

    `every_hours` beside them is the first source's: all that 1.4.1 writes,
    which keeps the rest of the row as it is.
    """

    kept = switch.remembered if switch is not None else {}
    found = vpatch_store.ONLY_MAIN
    listed = kept.get("sources")
    if isinstance(listed, list):
        known = [
            entry for entry in listed if isinstance(entry, dict) and entry.get("source") in KIND
        ]
        try:
            found = vpatch_store.checked_settings(True, None, known).sources
        except vpatch_store.StoreError:
            found = vpatch_store.ONLY_MAIN
    hours = kept.get("every_hours")
    if isinstance(hours, int) and hours in vpatch_store.FETCH_HOURS:
        found = (replace(found[0], every_hours=hours), *found[1:])
    return found


def not_added(wanted: Iterable[Source]) -> list[Kind]:
    """The kinds *Add source* offers."""

    has = {source.source for source in wanted}
    return [kind for kind in KINDS if kind.id not in has]


# - the job ------------------------------------------------------------------


def queue_settings(
    connection: Any,
    *,
    enabled: bool,
    sources: tuple[Source, ...],
    actor: str,
    via: str,
    key: UUID,
) -> db.Job:
    """Queue what the row says for root's file, in the caller's transaction."""

    payload = vpatch_store.settings_document(Settings(enabled, sources))
    return _queue(connection, payload, actor=actor, via=via, key=key)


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


def keep_sources(
    connection: Any, switch: db.FeatureSwitch, wanted: Iterable[Source], *, actor: str
) -> tuple[Source, ...]:
    """The sources, kept with the switch and applied by no job: the caller queues one."""

    try:
        kept = vpatch_store.in_order(wanted)
    except vpatch_store.StoreError as exc:
        raise FormProblem(f"{str(exc)[:1].upper()}{str(exc)[1:]}.") from None
    db.set_feature_remembered(
        connection,
        name=features.VIRTUAL_PATCHING,
        remembered={
            **switch.remembered,
            "every_hours": kept[0].every_hours,
            "sources": [asdict(source) for source in kept],
        },
        actor=actor,
    )
    return kept


def save(
    connection: Any,
    switch: db.FeatureSwitch,
    wanted: Iterable[Source],
    *,
    actor: str,
    via: str,
    key: UUID,
) -> db.Job:
    """The sources, kept with the switch and applied by one job."""

    kept = keep_sources(connection, switch, wanted, actor=actor)
    return queue_settings(
        connection, enabled=switch.enabled, sources=kept, actor=actor, via=via, key=key
    )


def with_source(switch: db.FeatureSwitch, source: object, url: str, hours: object) -> list[Source]:
    """The sources with this one as the form holds it, whether it was there or not."""

    try:
        asked = vpatch_store.checked_source(source, url.strip(), hours)
    except vpatch_store.StoreError as exc:
        raise FormProblem(f"{str(exc)[:1].upper()}{str(exc)[1:]}.") from None
    return [*(kept for kept in sources(switch) if kept.source != asked.source), asked]


def accept(
    connection: Any, source: str, held_at: str, *, actor: str, via: str, key: UUID
) -> db.Job:
    """*Accept*: the source's version held at `held_at` is taken, if it is still the one held."""

    asked = {"accept": held_at, "source": source}
    try:
        vpatch_store.checked_accept(asked)
    except vpatch_store.StoreError:
        raise FormProblem("That is not the time a version was held.") from None
    return _queue(connection, asked, actor=actor, via=via, key=key)


def held_time(state: db.VpatchSource | None) -> str:
    """The time a held version is accepted by; empty while none is."""

    if state is None or state.held_at is None:
        return ""
    return state.held_at.astimezone(UTC).isoformat()


# - in step with the manager -------------------------------------------------


def _on_the_manager(state: db.VpatchState) -> dict[str, Source]:
    return {
        entry.source: Source(entry.source, entry.url, entry.every_hours) for entry in state.sources
    }


def out_of_step(
    *,
    enabled: bool,
    wanted: Sequence[Source],
    state: db.VpatchState | None,
    job: db.Job | None,
) -> tuple[str, ...]:
    """The sources root's file has otherwise than the row, by `Kind.id`; also those only it has.

    Before the poller's first reading nothing is known and nothing is said. A
    reading made before the newest apply finished is older than the change.
    What the sources are is of no matter while nothing is fetched.
    """

    if state is None:
        return ()
    manager = _on_the_manager(state)
    row = {source.source: source for source in wanted}
    names = list(dict.fromkeys([*row, *manager]))
    if state.enabled != enabled:
        differ = names
    elif enabled:
        differ = [name for name in names if row.get(name) != manager.get(name)]
    else:
        differ = []
    taken_at_its_word = (
        job is not None
        and job.state == "done"
        and _asks_for(job, enabled, wanted)
        and job.finished_at is not None
        and state.seen_at < job.finished_at
    )
    return () if taken_at_its_word else tuple(differ)


def _asks_for(job: db.Job, enabled: bool, wanted: Sequence[Source]) -> bool:
    asked = vpatch_store.settings_document(Settings(enabled, tuple(wanted)))
    return all(job.payload.get(name) == value for name, value in asked.items())


def newest_apply(connection: Any) -> db.Job | None:
    """The newest job that carried the settings; not one that accepted a version."""

    return next(
        (job for job in db.operation_jobs(connection, OPERATION, limit=20) if _is_apply(job)), None
    )


def _is_apply(job: db.Job) -> bool:
    return "enabled" in job.payload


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
class SourceRow:
    """One source on the card."""

    source: str
    name: str
    host: str
    url: str
    href: str
    """Its *Edit*; empty for one only the manager has."""
    every: str
    rules: str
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


@dataclass(frozen=True)
class Card:
    rules: str
    """The rules in force, each once however many sources have it."""
    problem: str
    """Why the rules in force are not what the sources have now; empty while they are."""
    used_by: str
    can_add: bool
    rows: list[SourceRow]


def figure(count: int) -> str:
    return f"{count:,}".replace(",", " ")


def rules_text(state: db.VpatchState | None) -> str:
    """How many rules are in force, wherever it is said."""

    if state is None or state.taken_at is None:
        return "Not fetched yet"
    return f"{figure(state.patches)} rule{'' if state.patches == 1 else 's'}"


def proxies_text(used: Mapping[str, Iterable[str]]) -> str:
    """How many proxies virtual patching looks at; empty for none."""

    count = sum(len(tuple(names)) for names in used.values())
    return f"{count} prox{'y' if count == 1 else 'ies'}" if count else ""


def host_of(url: str) -> str:
    return urllib.parse.urlsplit(url).netloc


def _fetched(state: db.VpatchSource | None) -> tuple[str, str, str]:
    if state is None or state.attempted_at is None:
        return "Not fetched yet", "muted", ""
    if state.failed_at is None or state.failed_at != state.attempted_at:
        return moments.moment(state.fetched_at or state.attempted_at), "", ""
    title = f"Failed {moments.moment(state.failed_at)}: {state.error}"
    if state.fetched_at is None:
        return "Failed · never fetched", "warning", title
    since = "new rules not taken" if state.failure == "rules" else "not reached since"
    return f"{moments.moment(state.fetched_at)} · {since}", "warning", title


def _under_way(job: db.Job, *, writes: bool) -> tuple[str, str, str]:
    busy = queue.busy_with(job, writes=writes)
    if not busy.working:
        return busy.label, busy.tone, f"/jobs/{job.id}"
    return "Applying", "info", f"/jobs/{job.id}"


def _apply_status(
    job: db.Job | None, *, enabled: bool, wanted: Sequence[Source], writes: bool
) -> tuple[str, str, str]:
    """What the newest apply of the settings is doing, or that it failed."""

    if job is None or job.state == "done":
        return "", "", ""
    if job.state in {"pending", "running"}:
        return _under_way(job, writes=writes)
    if _asks_for(job, enabled, wanted):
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
    """The card, or None while the feature is off and the manager's file agrees.

    `applied` is the `vpatch_apply` jobs, newest first: the newest that
    carried the settings for whether the manager's file can already be the
    row's, and a source's newest *Accept* for the version it holds.
    """

    if switch is None:
        return None
    jobs = list(applied)
    wanted = sources(switch)
    settings_job = next((job for job in jobs if _is_apply(job)), None)
    applying = _apply_status(settings_job, enabled=switch.enabled, wanted=wanted, writes=writes)
    differ = out_of_step(enabled=switch.enabled, wanted=wanted, state=state, job=settings_job)
    if not switch.enabled and not applying[0] and not differ:
        return None
    #
    # A job for the settings is shown on the sources it changes; on every one
    # where that is not known, or where it changes none.
    #
    concerned = differ or tuple(source.source for source in wanted)
    listed = list(wanted)
    if state is not None:
        has = {source.source for source in wanted}
        listed += [
            source
            for name, source in _on_the_manager(state).items()
            if name not in has and name in differ
        ]
    rows = []
    for source in listed:
        only_there = source not in wanted
        status, tone, href = applying if source.source in concerned else ("", "", "")
        if not status and source.source in differ:
            status, tone = (ONLY_ON_THE_MANAGER if only_there else NOT_APPLIED), "warning"
        rows.append(
            _source_row(
                source,
                state.source(source.source) if state is not None else None,
                state,
                next((job for job in jobs if _accepted_source(job) == source.source), None),
                (status, tone, href),
                only_there=only_there,
                editable=writes and switch.enabled and not only_there,
                writes=writes,
            )
        )
    return Card(
        rules=rules_text(state),
        problem=f"Failed {moments.moment(state.failed_at)}: {state.error}"
        if state is not None and state.failed_at is not None
        else "",
        used_by=proxies_text(used) or "no proxy",
        can_add=writes and switch.enabled and bool(not_added(wanted)),
        rows=rows,
    )


def _source_row(
    source: Source,
    seen: db.VpatchSource | None,
    state: db.VpatchState | None,
    accepting: db.Job | None,
    applying: tuple[str, str, str],
    *,
    only_there: bool,
    editable: bool,
    writes: bool,
) -> SourceRow:
    status, tone, href = applying
    button = "apply_again" if status in {"Apply failed", NOT_APPLIED, ONLY_ON_THE_MANAGER} else ""
    held_at = held_time(seen)
    if not status and accepting is not None and accepting.state in {"pending", "running"}:
        status, tone, href = _under_way(accepting, writes=writes)
    elif not status and held_at and seen is not None and state is not None:
        asked = accepting is not None and accepts(accepting, source.source, held_at)
        if asked and accepting is not None and accepting.state == "done":
            if accepting.finished_at is not None and state.seen_at < accepting.finished_at:
                # Accepted, and the pass that takes it has not been read yet.
                status, tone = "Accepted", "info"
        elif asked and accepting is not None:
            status, tone, href = "Accept failed", "critical", f"/jobs/{accepting.id}"
            button = "accept"
        if not status:
            status, tone = f"New rules held · {figure(seen.held_patches)}", "warning"
            button = "accept"
    fetched, fetched_tone, title = _fetched(seen)
    return SourceRow(
        source=source.source,
        name=source.kind.name if source.source in KIND else source.source,
        host=host_of(source.url),
        url=source.url,
        href=f"/settings/virtual-patching/{source.source}/edit" if editable else "",
        every=f"{source.every_hours} h",
        rules=figure(seen.patches) if seen is not None and seen.taken_at is not None else "",
        fetched=fetched,
        fetched_tone=fetched_tone,
        fetched_title=title,
        status=status,
        status_tone=tone,
        job_href=href,
        button=button if writes else "",
        held_at=held_at if button == "accept" else "",
    )


def _accepted_source(job: db.Job) -> str:
    """Whose version the job accepts; 1.4.1's names none, and had one source."""

    return str(job.payload.get("source", vpatch_store.MAIN)) if "accept" in job.payload else ""


def accepts(job: db.Job, source: str, held_at: str) -> bool:
    """Whether this job accepted the version the source held at that time."""

    asked = job.payload.get("accept")
    return (
        bool(held_at)
        and isinstance(asked, str)
        and _accepted_source(job) == source
        and vpatch_store.same_moment(asked, held_at)
    )


def detail(state: db.VpatchState | None, *, on: bool, missing: str) -> str:
    """What the feature's row says beside its switch."""

    return missing or (rules_text(state) if on else "")


def removal(source: str, state: db.VpatchState | None, used: Mapping[str, Iterable[str]]) -> str:
    """What removing the source does, as one sentence."""

    seen = state.source(source) if state is not None else None
    if seen is None or seen.taken_at is None:
        return "It has no rules in force."
    if not seen.alone:
        return "Another source has every one of its rules, so they all stay in force."
    rules = f"{figure(seen.alone)} rule{'' if seen.alone == 1 else 's'}"
    proxies = proxies_text(used)
    if not proxies:
        return (
            f"Its {rules} that no other source has {'goes' if seen.alone == 1 else 'go'} with it."
        )
    stop = "stops" if seen.alone == 1 else "stop"
    return f"Its {rules} that no other source has {stop} protecting {proxies}."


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
