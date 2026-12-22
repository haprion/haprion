"""What the refresh timer does with the virtual patches, apart from where it runs (B628).

A pass asks the source for its index when the time has come, works through a
version that is new (`vpatch_rules`), and puts it in force: no observation
period, since the requests it was tried on are the ones that can be tried here.
Then every cluster gets the rules in force, written under its certificate
directory, where its nodes fetch them with the key they fetch certificates with:

    <certificate root>/<cluster>/vpatch/rules.conf

A version that cannot be fetched, converted or loaded, or that stops an ordinary
request, leaves the rules in force as they are, and the state says why. That is
nobody's to accept. A version with less than half the patches is held instead,
and *Accept* on Settings, or `haprion-vpatch-refresh --accept`, sends it: the
source may have dropped them on purpose.

With the feature off nothing is fetched. The rules already in force stay in
force, and still reach a cluster that does not have them.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from haprion import certificates, cluster_files, vpatch_rules, vpatch_store
from haprion.cluster_files import ClusterTarget
from haprion.vpatch_rules import Convert, Fetch, RulesError
from haprion.vpatch_store import Settings, State

RETRY = dt.timedelta(hours=1)


@dataclass(frozen=True)
class Pass:
    state: State
    fetched: bool
    changed: tuple[str, ...]
    failed: dict[str, str]
    """The clusters whose file could not be written, and why; the others got theirs."""


def due(settings: Settings, state: State, now: dt.datetime) -> bool:
    """Whether the source is to be asked now: a failed attempt again within the hour."""

    if not settings.enabled:
        return False
    if state.attempted_at is None:
        return True
    attempted = dt.datetime.fromisoformat(state.attempted_at)
    if attempted.tzinfo is None:
        return True
    every = dt.timedelta(hours=settings.every_hours)
    failed = state.failed_at is not None and state.failed_at == state.attempted_at
    return now >= attempted + (min(every, RETRY) if failed else every)


def refresh(
    state: State, now: dt.datetime, directory: Path, *, fetch: Fetch, convert: Convert, by: str
) -> State:
    """Ask the source and put a new version in force, or say why not; the state it leaves."""

    stamp = now.isoformat()
    kept = vpatch_store.kept(directory)
    #
    # The index is asked for whole unless it was worked through, by this
    # converter, and what came of it is still here and is what the state says.
    #
    told = kept is not None and vpatch_store.described(state, kept)
    current = (
        state.prepared_by == by
        and told
        and (state.held_at is None or vpatch_store.held(state, directory) is not None)
    )
    if kept is not None and not told:
        state = replace(vpatch_store.describe(state, kept, stamp), etag="")
    asked = replace(state, attempted_at=stamp, failed_at=None, failure="", error="")
    try:
        answer = vpatch_rules.fetch_index(fetch, state.etag if current else "")
        if answer.unchanged:
            return asked if state.held_at is not None else replace(asked, fetched_at=stamp)
        found = vpatch_rules.listing(answer.body)
        new = vpatch_rules.prepare(found, directory, fetch=fetch, convert=convert)
    except RulesError as exc:
        return replace(asked, failed_at=stamp, failure=exc.failure, error=str(exc)[:500])
    worked = replace(asked, etag=answer.etag, prepared_by=by)
    if vpatch_rules.shrank(kept, new):
        return vpatch_store.hold(new, worked, stamp, directory)
    if kept is not None and kept == new:
        vpatch_store.release_held(directory)
        return replace(vpatch_store.nothing_held(worked), fetched_at=stamp)
    return replace(vpatch_store.keep(new, worked, stamp, directory), fetched_at=stamp)


def run(
    settings: Settings,
    targets: Sequence[ClusterTarget],
    now: dt.datetime,
    *,
    fetch: Fetch = vpatch_rules.fetch,
    convert: Convert = vpatch_rules.convert,
    prepared_by: Callable[[], str] = vpatch_rules.prepared_by,
    state_directory: Path = vpatch_store.STATE,
    force: bool = False,
    before_change: Callable[[str], None] | None = None,
) -> Pass:
    """One pass: ask when it is time (or with `force`), then write every cluster."""

    if now.tzinfo is None:
        raise ValueError("the time of a pass is in UTC, with its zone")
    state = vpatch_store.read_state(state_directory)
    state = vpatch_store.accept_requested(state, now.isoformat(), state_directory)
    asks = force or due(settings, state, now)
    if asks:
        try:
            state = refresh(
                state, now, state_directory, fetch=fetch, convert=convert, by=prepared_by()
            )
        except RulesError as exc:  # no converter to work with: nothing was asked
            stamp = now.isoformat()
            state = replace(
                state, attempted_at=stamp, failed_at=stamp, failure=exc.failure, error=str(exc)
            )
        vpatch_store.write_state(state, state_directory)
    rules = vpatch_store.kept(state_directory)
    changed = []
    failed: dict[str, str] = {}
    if rules is not None:
        content = rules.conf.encode("utf-8")
        for target in targets:
            try:
                if cluster_files.write(
                    target,
                    certificates.VPATCH_DIRECTORY,
                    vpatch_store.RULES_FILE,
                    content,
                    before_change=before_change,
                ):
                    changed.append(target.cluster)
            except OSError as exc:
                failed[target.cluster] = cluster_files.not_written(exc)
    return Pass(state=state, fetched=asks, changed=tuple(changed), failed=failed)
