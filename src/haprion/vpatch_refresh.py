"""What the refresh timer does with the virtual patches, apart from where it runs (B628, B633).

A pass asks each source for its index when its time has come, works through a
version that is new (`vpatch_rules`), and takes it: no observation period,
since the requests it was tried on are the ones that can be tried here. What
the sources have in force is then put together, and every cluster gets it,
written under its certificate directory, where its nodes fetch it with the key
they fetch certificates with:

    <certificate root>/<cluster>/vpatch/rules.conf

A version that cannot be fetched, converted or loaded, or that stops an ordinary
request, leaves its source's rules as they are, and the source's state says why.
That is nobody's to accept. A version with less than half the patches is held
instead, and *Accept* on Settings, or `haprion-vpatch-refresh --accept`, sends
it: the source may have dropped them on purpose. Neither keeps another source's
new version from the nodes.

The rules in force are only ever replaced by rules. They stay when the sources
cannot be put together, when one of them has lost its files, and when none of
them has any yet.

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
from haprion.vpatch_rules import Convert, Fetch, Part, RulesError
from haprion.vpatch_store import CACHE, Rules, Settings, Source, State

RETRY = dt.timedelta(hours=1)


@dataclass(frozen=True)
class Pass:
    sources: dict[str, State]
    """What came of each source Settings has, by `Kind.id`."""
    state: State
    """The rules in force."""
    fetched: tuple[str, ...]
    """The sources that were asked."""
    changed: tuple[str, ...]
    failed: dict[str, str]
    """The clusters whose file could not be written, and why; the others got theirs."""


def _failed(state: State) -> bool:
    return state.failed_at is not None and state.failed_at == state.attempted_at


def _whole(state: State, home: Path) -> bool:
    """Whether the source's rules are there as its state says, and what they were made of."""

    if state.taken_at is None:
        return True
    rules = vpatch_store.kept(home)
    return rules is not None and vpatch_rules.has_files_of(rules, home / CACHE)


def due(settings: Settings, source: Source, state: State, home: Path, now: dt.datetime) -> bool:
    """Whether the source is to be asked now: a failed attempt again within the hour.

    At once at an address it has not been asked at, and when a file of what it
    has in force is gone and no version of it waits to be accepted.
    """

    if not settings.enabled:
        return False
    if state.attempted_at is None or state.url != source.url:
        return True
    attempted = dt.datetime.fromisoformat(state.attempted_at)
    if attempted.tzinfo is None:
        return True
    every = dt.timedelta(hours=source.every_hours)
    if now >= attempted + (min(every, RETRY) if _failed(state) else every):
        return True
    return not _failed(state) and state.held_at is None and not _whole(state, home)


def refresh(
    source: Source,
    state: State,
    now: dt.datetime,
    directory: Path,
    *,
    fetch: Fetch,
    convert: Convert,
    by: str,
) -> State:
    """Ask the source and take a new version, or say why not; the state it leaves."""

    stamp = now.isoformat()
    kept = vpatch_store.kept(directory)
    held = vpatch_store.held(state, directory)
    #
    # The index is asked for whole unless it was worked through, by this
    # converter and from this address, and what came of it is still here and
    # is what the state says.
    #
    told = kept is not None and vpatch_store.described(state, kept)
    current = (
        state.prepared_by == by
        and state.url == source.url
        and told
        and _whole(state, directory)
        and (state.held_at is None or held is not None)
    )
    if kept is not None and not told:
        state = replace(vpatch_store.describe(state, kept, stamp), etag="")
    asked = replace(state, url=source.url, attempted_at=stamp, failed_at=None, failure="", error="")
    if state.url != source.url:
        asked = replace(asked, etag="")
    try:
        answer = vpatch_rules.fetch_index(fetch, source.url, state.etag if current else "")
        if answer.unchanged:
            return asked if state.held_at is not None else replace(asked, fetched_at=stamp)
        found = vpatch_rules.listing(answer.body, source.kind.collection)
        new = vpatch_rules.prepare(
            found,
            directory,
            url=source.url,
            fetch=fetch,
            convert=convert,
            keep={
                patch.source
                for rules in (kept, held)
                if rules is not None
                for patch in rules.patches
            },
        )
    except RulesError as exc:
        return replace(asked, failed_at=stamp, failure=exc.failure, error=str(exc)[:500])
    worked = replace(asked, etag=answer.etag, prepared_by=by)
    #
    # Against what the state says was taken when its files are gone, so that a
    # lost file does not let a source that lost its patches through (review
    # 26-12-23, R06).
    #
    had = len(kept.patches) if kept is not None else state.patches if state.taken_at else 0
    if vpatch_rules.shrank(had, new):
        return vpatch_store.hold(new, worked, stamp, directory)
    if kept is not None and kept == new:
        vpatch_store.release_held(directory)
        return replace(vpatch_store.nothing_held(worked), fetched_at=stamp)
    return replace(vpatch_store.keep(new, worked, stamp, directory), fetched_at=stamp)


def _ask(
    source: Source,
    state: State,
    now: dt.datetime,
    home: Path,
    *,
    fetch: Fetch,
    convert: Convert,
    prepared_by: Callable[[], str],
) -> State:
    try:
        return refresh(source, state, now, home, fetch=fetch, convert=convert, by=prepared_by())
    except RulesError as exc:  # no converter to work with: nothing was asked
        stamp = now.isoformat()
        return replace(
            state,
            url=source.url,
            etag=state.etag if state.url == source.url else "",
            attempted_at=stamp,
            failed_at=stamp,
            failure=exc.failure,
            error=str(exc)[:500],
        )


# - the sources put together -------------------------------------------------


def _version(
    parts: Sequence[Part],
    state: State,
    in_force: Rules | None,
    directory: Path,
    *,
    convert: Convert,
    prepared_by: Callable[[], str],
) -> tuple[Rules, str]:
    """The parts as one version, and what it was worked through with.

    One source's is its own, tried when it was taken. More are worked through
    together when a patch among them, or what tries them, is another than for
    the rules in force.
    """

    by = prepared_by()
    if in_force is not None and state.prepared_by == by:
        wanted = {name: patch.source for name, (patch, _) in vpatch_rules.union(parts).items()}
        if {patch.name: patch.source for patch in in_force.patches} == wanted:
            return replace(in_force, version=vpatch_rules.version_of(parts)), by
    return vpatch_rules.together(parts, directory, convert=convert), by


def put_in_force(
    settings: Settings,
    states: dict[str, State],
    now: dt.datetime,
    directory: Path,
    *,
    convert: Convert,
    prepared_by: Callable[[], str],
) -> State:
    """Make what the sources have the rules in force, or say why it is not; their state."""

    stamp = now.isoformat()
    state = vpatch_store.read_state(directory)
    had = state.sources.split() if state.taken_at is not None else []
    parts: dict[str, Part] = {}
    for source in settings.sources:
        home = vpatch_store.home(source.source, directory)
        rules = vpatch_store.kept(home)
        if rules is not None:
            parts[source.source] = Part(rules, home / CACHE)
        elif states[source.source].taken_at is not None or source.source in had:
            return state  # its files are fetched again; without them its patches would go
    if not parts:
        return state
    before = state
    in_force = vpatch_store.kept(directory)
    try:
        if len(parts) == 1:
            ((name, part),) = parts.items()
            new, by = part.rules, states[name].prepared_by
        else:
            new, by = _version(
                list(parts.values()),
                state,
                in_force,
                directory,
                convert=convert,
                prepared_by=prepared_by,
            )
    except RulesError as exc:
        error = str(exc)[:500]
        state = replace(
            state,
            sources=state.sources or " ".join(parts),
            failed_at=state.failed_at if state.error == error else stamp,
            failure=exc.failure,
            error=error,
        )
    else:
        state = replace(
            state, sources=" ".join(parts), prepared_by=by, failed_at=None, failure="", error=""
        )
        if in_force is None or in_force != new:
            state = vpatch_store.keep(new, state, stamp, directory)
        elif not vpatch_store.described(state, in_force):
            state = vpatch_store.describe(state, in_force, stamp)
    if state != before:
        vpatch_store.write_state(state, directory)
    _count_alone(vpatch_store.kept(directory), parts, states, directory)
    return state


def _count_alone(
    in_force: Rules | None, parts: dict[str, Part], states: dict[str, State], directory: Path
) -> None:
    """How many of the patches in force go if a source is removed, in its state.

    Of those in force, and not of its own: they are not the same while the
    sources cannot be put together.
    """

    sent = {patch.name for patch in in_force.patches} if in_force is not None else set()
    names = {source: {patch.name for patch in part.rules.patches} for source, part in parts.items()}
    for source in names:
        alone = len(sent.difference(*(own for other, own in names.items() if other != source)))
        if states[source].alone != alone:
            states[source] = replace(states[source], alone=alone)
            vpatch_store.write_state(states[source], vpatch_store.home(source, directory))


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
    """One pass: ask the sources whose time it is (or all, with `force`), then write every cluster."""

    if now.tzinfo is None:
        raise ValueError("the time of a pass is in UTC, with its zone")
    vpatch_store.move_in(state_directory)
    vpatch_store.drop_others(settings, state_directory)
    states: dict[str, State] = {}
    fetched = []
    for source in settings.sources:
        home = vpatch_store.home(source.source, state_directory)
        home.mkdir(mode=0o755, parents=True, exist_ok=True)
        state = vpatch_store.read_state(home)
        if state.url != source.url:
            state = vpatch_store.drop_held(state, home)
        state = vpatch_store.accept_requested(state, now.isoformat(), home)
        if force or due(settings, source, state, home, now):
            state = _ask(
                source,
                state,
                now,
                home,
                fetch=fetch,
                convert=convert,
                prepared_by=prepared_by,
            )
            vpatch_store.write_state(state, home)
            fetched.append(source.source)
        states[source.source] = state
    in_force = put_in_force(
        settings, states, now, state_directory, convert=convert, prepared_by=prepared_by
    )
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
    return Pass(
        sources=states,
        state=in_force,
        fetched=tuple(fetched),
        changed=tuple(changed),
        failed=failed,
    )
