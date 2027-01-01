"""What the WAF found and counted."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from haprion import crs
from psycopg import Connection, sql
from psycopg.rows import class_row
from psycopg.types.json import Jsonb

from haprion_ui import traffic_logs


@dataclass(frozen=True, slots=True)
class WafFinding:
    """One rule's matches on one object and part of the request (Fas 21, B234)."""

    cluster: str
    object: str
    rule_id: int
    field: str
    requests: int
    clients: int
    last_seen: datetime
    matched: str
    paths: list[str]
    path_count: int
    # Above the object's blocking level when it matched: found, not counted (B557).
    observed: bool = False
    # The virtual patch it is of (B628), and then no rule's number; empty for the rule set's.
    patch: str = ""


#
# The paths a finding lists, and the findings a page shows. Bounded so a scan
# that touched ten thousand paths with one rule is one row with its first
# twenty paths, not a page nobody can read; the count says there were more.
#
WAF_FINDING_PATHS = 20


WAF_FINDING_LIMIT = 500


class WafFindings(list[WafFinding]):
    """The findings read, and whether the week held more than were handed out.

    The limit is per class (R02): the blocking findings, the observed ones and
    the virtual patches' (B628) are cut apart, so the noise of an observed level
    cannot push what blocks out of the list.
    """

    truncated_blocking: bool = False
    truncated_observed: bool = False
    truncated_patches: bool = False
    truncated_crs: bool = False
    """The rule set's own that block. `truncated_blocking` is the API's figure: either of the two."""

    @property
    def truncated(self) -> bool:
        return self.truncated_blocking or self.truncated_observed


def waf_findings(
    connection: Connection[Any], *, clusters: Sequence[str], since: datetime, name: str = ""
) -> WafFindings:
    """What the engine matched since then, per cluster, object, rule and field.

    Read from the counts kept as the matches arrive (0054), not from the
    matches themselves: an attack's hundred thousand rows are a few rows here.
    The window starts on the hour `since` falls in, which is how they are kept.
    `name` narrows them to one object, before the newest are kept: another's
    many cannot push its own out.
    """

    #
    # A field is one however it is spelt (`proxy_model.waf_field_key`: its lower case),
    # so the rows are grouped on that, and the spelling shown is the one with the
    # most requests (the first in order on a tie).
    #
    with connection.cursor(row_factory=class_row(WafFinding)) as cursor:
        cursor.execute(
            "with paths as ("
            "  select cluster, object, rule_id, lower(field) as fkey, observed, patch, "
            "         sum(requests)::int as requests, "
            "         max(last_seen) as last_seen, "
            "         (array_agg(matched order by last_seen desc))[1] as matched, "
            "         (array_agg(distinct path order by path))[1:%(paths)s] as paths, "
            "         count(distinct path)::int as path_count "
            "    from waf_finding_path "
            "   where cluster = any(%(clusters)s) and hour >= date_trunc('hour', %(since)s, 'UTC') "
            "     and (rule_id >= %(first)s or rule_id / 1000 = %(engine)s or patch <> '') "
            "     and (%(name)s = '' or object = %(name)s) "
            "   group by cluster, object, rule_id, lower(field), observed, patch"
            "), spelling as ("
            "  select distinct on (cluster, object, rule_id, lower(field), observed, patch) "
            "         cluster, object, rule_id, lower(field) as fkey, observed, patch, field "
            "    from ("
            "      select cluster, object, rule_id, field, observed, patch, sum(requests) as requests "
            "        from waf_finding_path "
            "       where cluster = any(%(clusters)s) "
            "         and hour >= date_trunc('hour', %(since)s, 'UTC') "
            "         and (rule_id >= %(first)s or rule_id / 1000 = %(engine)s or patch <> '') "
            "         and (%(name)s = '' or object = %(name)s) "
            "       group by cluster, object, rule_id, field, observed, patch"
            "    ) spelt "
            "   order by cluster, object, rule_id, lower(field), observed, patch, requests desc, field"
            "), clients as ("
            "  select cluster, object, rule_id, lower(field) as fkey, observed, patch, "
            "         count(distinct nullif(client, ''))::int as clients "
            "    from waf_finding_client "
            "   where cluster = any(%(clusters)s) and hour >= date_trunc('hour', %(since)s, 'UTC') "
            "     and (rule_id >= %(first)s or rule_id / 1000 = %(engine)s or patch <> '') "
            "     and (%(name)s = '' or object = %(name)s) "
            "   group by cluster, object, rule_id, lower(field), observed, patch"
            ") "
            "select cluster, object, rule_id, field, requests, clients, last_seen, matched, "
            "       paths, path_count, observed, patch "
            "  from ("
            "    select paths.cluster, paths.object, paths.rule_id, spelling.field, "
            "           paths.requests, "
            "           coalesce(clients.clients, 0) as clients, paths.last_seen, paths.matched, "
            "           paths.paths, paths.path_count, paths.observed, paths.patch, "
            "           row_number() over (partition by paths.observed, paths.patch <> '' "
            "                              order by paths.last_seen desc) as place "
            "      from paths "
            "      join spelling using (cluster, object, rule_id, fkey, observed, patch) "
            "      left join clients using (cluster, object, rule_id, fkey, observed, patch)"
            "  ) ranked "
            " where place <= %(limit)s "
            " order by last_seen desc",
            {
                "clusters": list(clusters),
                "since": since,
                "name": name,
                "paths": WAF_FINDING_PATHS,
                # One more than shown in each class, which is how a cut is told from a full list.
                "limit": WAF_FINDING_LIMIT + 1,
                "first": WAF_RULE_FIRST,
                "engine": crs.ENGINE_RULE_FILE,
            },
        )
        fetched = cursor.fetchall()
    #
    # The newest findings are kept, not the first objects in the alphabet: the
    # one that matters is the one that is happening now.
    #
    observed = [row for row in fetched if row.observed]
    blocking = [row for row in fetched if not row.observed and not row.patch]
    patched = [row for row in fetched if row.patch]
    found = WafFindings(
        row for rows in (observed, blocking, patched) for row in rows[:WAF_FINDING_LIMIT]
    )
    found.truncated_observed = len(observed) > WAF_FINDING_LIMIT
    found.truncated_patches = len(patched) > WAF_FINDING_LIMIT
    found.truncated_crs = len(blocking) > WAF_FINDING_LIMIT
    found.truncated_blocking = found.truncated_crs or found.truncated_patches
    # The objects in order; within one, what counts towards a refusal before what was only observed
    # (26-12-22), and the newest first in each. The second sort is stable, so the first one's order stays.
    found.sort(key=lambda row: row.last_seen, reverse=True)
    found.sort(key=lambda row: (row.cluster, row.object, row.observed))
    return found


def waf_finding_matched(
    connection: Connection[Any],
    *,
    cluster: str,
    object_: str,
    rule_id: int,
    field: str,
    since: datetime,
    patch: str = "",
) -> str:
    """What the rule last matched in that field of that object since then; empty where nothing.

    A virtual patch is asked for by its name, with 0 for the rule.

    Read for *Allow…* here, rather than carried in its link, so the value -
    which can be a request's own text - is in no address, history or proxy
    log (review 26-12-12, S1).
    """

    row = connection.execute(
        "select matched from waf_finding_path"
        " where cluster = %s and object = %s and rule_id = %s and patch = %s"
        "   and lower(field) = lower(%s)"
        "   and hour >= date_trunc('hour', %s, 'UTC')"
        " order by last_seen desc limit 1",
        (cluster, object_, rule_id, patch, field, since),
    ).fetchone()
    return str(row[0]) if row else ""


#
# The rule set's IDs start here; below are the exceptions' counters (B273),
# which count what was let through and are no finding, and the installation's
# own rules (crs.ENGINE_RULES, 1900xx), which are.
#
WAF_RULE_FIRST = 900000


@dataclass(frozen=True, slots=True)
class CounterScope:
    """What one exception covers, as its counter is read (review 26-10-11).

    An exception keeps its counter's number, and a number left free by one that
    was removed goes to the next one made (`waf_counter_numbers`); reading only
    within what this one covers - its field where it names one, its paths where
    it names any - keeps the earlier one's matches off its row.

    It is read from when the exception was made (`at`), so one that was edited,
    merged or put in another's place starts at 0. What stays is the counts' own
    grain: they are kept per hour, so the hour it was made in counts whole.
    """

    cluster: str
    object: str
    counter: int
    field: str
    paths: tuple[str, ...]
    at: datetime | None = None

    @property
    def rule(self) -> int:
        """The rule its counter counts for: a counter's last five digits are the rule's own (B273)."""

        return WAF_RULE_FIRST + self.counter % 100_000

    @property
    def kept_as(self) -> str:
        """What the exception is, as `waf_exception.scope` holds it (0147), in hex.

        Not its counter's number: what it let through is its own whichever
        number counted it.
        """

        what = [
            self.rule,
            self.field.lower(),
            sorted(set(self.paths)),
            self.at.astimezone(UTC).isoformat() if self.at is not None else "",
        ]
        return hashlib.sha256(json.dumps(what).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class WafCounted:
    """What one exception let through since it was made, within what it covers (B273, B639)."""

    requests: int
    clients: int
    last_seen: datetime | None
    recent: int = 0
    """Of the requests, those in the window, which *Edit* can narrow the exception to."""
    counted_from: datetime | None = None
    """Where the counts begin, for one that is older than they are; None where they are whole (0147)."""


def _counted_paths(paths: Sequence[str]) -> list[str]:
    """The paths as the collector stores them: the root also as `//`, which the counter counts."""

    return sorted({*paths, *(("//",) if "/" in paths else ())})


def _path_regex(path: str) -> str:
    """A path of an exception as an anchored regular expression: `*` is one non-empty segment.

    The comparison of `proxy_model.waf_path_covers`, which a `like` is not (`%`
    also matches a `/`), for every reader of a scope's paths.
    """

    def literal(segment: str) -> str:
        return "".join(ch if ch.isalnum() else "\\" + ch for ch in segment)

    return (
        "^"
        + "/".join("[^/]+" if segment == "*" else literal(segment) for segment in path.split("/"))
        + "$"
    )


def _path_regexes(paths: Sequence[str]) -> list[str]:
    return [_path_regex(path) for path in _counted_paths(paths)]


def _from(scope: CounterScope, since: datetime) -> datetime:
    """Where a scope's counts start: the window, or when the exception was made if later."""

    return max(since, scope.at) if scope.at is not None else since


#
# What the hourly counts hold of each scope between two times, per UTC day and
# the name it was logged under, and the clients behind it. One text for the
# page, which adds it to what is kept, and for the poller, which keeps it.
#
# An object renamed is logged under its old name until the nodes have the new
# one, so its earlier names are read too (`waf_exception.names`).
#
_WAF_SCOPE = (
    "with scope as materialized ("
    "  select s.id, s.cluster, s.object, s.counter, s.rule, s.field, s.paths, s.since, "
    "         decode(s.kept_as, 'hex') as kept_as "
    "    from jsonb_to_recordset(%(scopes)s) "
    "      as s (id int, cluster text, object text, counter int, rule int, field text, "
    "            paths text[], since timestamptz, kept_as text)"
    ")"
)
_WAF_LIVE = (
    _WAF_SCOPE + ", held as materialized ("  # noqa: S608 - literals of this file
    "  select scope.id, kept.id as kept_id, kept.names "
    "    from scope join waf_exception kept "
    "      on kept.cluster = scope.cluster and kept.object = scope.object "
    "     and kept.scope = scope.kept_as"
    "), called as materialized ("
    "  select id, object as name from scope "
    "  union "
    "  select held.id, earlier.name "
    "    from held cross join unnest(held.names) as earlier (name)"
    "), live as materialized ("
    "  select scope.id, called.name, (p.hour at time zone 'UTC')::date as day, "
    "         sum(p.requests)::bigint as requests, max(p.last_seen) as last_seen "
    "    from scope join called using (id) join waf_finding_path p "
    "      on p.cluster = scope.cluster and p.object = called.name and p.rule_id = scope.counter "
    "     and p.hour >= date_trunc('hour', %(from)s::timestamptz, 'UTC') "
    "     and p.hour < %(until)s::timestamptz "
    "     and (scope.since is null or p.hour >= date_trunc('hour', scope.since, 'UTC')) "
    "     and (scope.field = '' or lower(p.field) = lower(scope.field)) "
    "     and (cardinality(scope.paths) = 0 or p.path ~ any(scope.paths)) "
    "   group by 1, 2, 3"
    "), live_client as materialized ("
    "  select id, substr(sha256(convert_to(client, 'UTF8')), 1, 16) as client from ("
    "  select distinct scope.id, c.client "
    "    from scope join called using (id) join waf_finding_client c "
    "      on c.cluster = scope.cluster and c.object = called.name and c.rule_id = scope.counter "
    "     and c.hour >= date_trunc('hour', %(from)s::timestamptz, 'UTC') "
    "     and c.hour < %(until)s::timestamptz "
    "     and (scope.since is null or c.hour >= date_trunc('hour', scope.since, 'UTC')) "
    "     and (scope.field = '' or lower(c.field) = lower(scope.field)) "
    "     and (cardinality(scope.paths) = 0 or c.path ~ any(scope.paths)) "
    "   where c.client <> '') as seen"
    ") "
)


def _listed_scopes(scopes: Sequence[CounterScope]) -> Jsonb:
    return Jsonb(
        [
            {
                "id": index,
                "cluster": scope.cluster,
                "object": scope.object,
                "counter": scope.counter,
                "rule": scope.rule,
                "field": scope.field,
                "paths": _path_regexes(scope.paths) if scope.paths else [],
                "since": scope.at.isoformat() if scope.at is not None else None,
                "kept_as": scope.kept_as,
            }
            for index, scope in enumerate(scopes)
        ]
    )


#
# The clients counted per exception. Nothing removes the ones kept, and whoever
# calls from many addresses decides how many there are, so there is an end to
# it: a figure this large answers the question as well as a larger one.
#
WAF_KEPT_CLIENTS = 10_000


def waf_counted(
    connection: Connection[Any],
    *,
    scopes: Sequence[CounterScope],
    since: datetime,
) -> dict[CounterScope, WafCounted]:
    """What each exception let through since it was made, within what it covers.

    What is kept (0147) and what the hours since `since` hold: of a day both
    know, the larger, as the poller keeps it. Older hours are the poller's
    alone.

    A path is compared as the collector stored it, the request's own path; one
    the engine reached through normalising (`/a/./b`, an encoded letter) is
    counted by the counter and left out here.
    """

    if not scopes:
        return {}
    with connection.cursor() as cursor:
        cursor.execute(
            _WAF_LIVE + ", day as ("  # noqa: S608 - literals of this file
            "  select id, name, counter, day, max(requests) as requests, max(last_seen) as last_seen "
            "    from (select id, name, counter, day, requests, last_seen from live join scope using (id) "
            "          union all "
            "          select held.id, d.object, d.counter, d.day, d.requests, d.last_seen "
            "            from held join waf_exception_day d on d.exception_id = held.kept_id) as either "
            "   group by id, name, counter, day"
            "), client as ("
            "  select id, client from live_client "
            "  union "
            "  select held.id, c.client "
            "    from held join waf_exception_client c on c.exception_id = held.kept_id"
            ") "
            "select scope.id, "
            "       (select coalesce(sum(requests), 0)::bigint from day where day.id = scope.id), "
            "       (select least(count(*), %(most)s)::int from client where client.id = scope.id), "
            "       (select max(last_seen) from day where day.id = scope.id), "
            "       (select coalesce(sum(requests), 0)::bigint from live where live.id = scope.id), "
            "       (select at from waf_exception_start where scope.since is null or scope.since < at) "
            "  from scope",
            {
                "scopes": _listed_scopes(scopes),
                "from": since,
                "until": "infinity",
                "most": WAF_KEPT_CLIENTS,
            },
        )
        rows = cursor.fetchall()
    return {
        scopes[index]: WafCounted(
            requests=requests,
            clients=clients,
            last_seen=last_seen,
            recent=recent,
            counted_from=counted_from,
        )
        for index, requests, clients, last_seen, recent, counted_from in rows
    }


def _each_scope(scopes: Sequence[CounterScope]) -> Jsonb:
    """The scopes, two that name the same as one: a row is written once in a statement."""

    return _listed_scopes(
        list({(scope.object, scope.kept_as): scope for scope in reversed(scopes)}.values())
    )


def waf_hold_exceptions(
    connection: Connection[Any],
    *,
    cluster: str,
    scopes: Sequence[CounterScope],
    published: Collection[str],
) -> None:
    """A row for each of a cluster's published exceptions, and a renamed object's rows moved (0147).

    A renamed object brings its exceptions, each with the time it was made. So
    one with no row yet, whose like has a row under a name no longer
    `published`, is that one under its new name. A copy that was published
    beside the original has a row of its own from then, and takes over nothing
    when the original goes. One without a time is not moved: two objects may
    have written the same.

    An earlier name that is `published` again is another object's from then on,
    and stays that when it goes too.
    """

    if not scopes:
        return
    values = {"scopes": _each_scope(scopes), "cluster": cluster, "published": sorted(published)}
    with connection.cursor() as cursor:
        cursor.execute(
            "update waf_exception set names = array("
            "    select name from unnest(names) as earlier (name) "
            "     where name <> all(%(published)s::text[])) "
            " where cluster = %(cluster)s and names && %(published)s::text[]",
            values,
        )
        cursor.execute(
            _WAF_SCOPE + ", heir as ("  # noqa: S608 - literals of this file
            "  select distinct on (scope.object, scope.kept_as) old.id, scope.object "
            "    from scope join waf_exception old "
            "      on old.cluster = %(cluster)s and old.scope = scope.kept_as "
            "     and old.made_at is not null and old.object <> all(%(published)s::text[]) "
            "   where not exists (select 1 from waf_exception own "
            "                      where own.cluster = %(cluster)s and own.object = scope.object "
            "                        and own.scope = scope.kept_as) "
            "   order by scope.object, scope.kept_as, "
            "            (select max(d.day) from waf_exception_day d where d.exception_id = old.id) "
            "              desc nulls last, old.id desc"
            "), one as (select distinct on (id) id, object from heir order by id, object) "
            "update waf_exception as kept "
            "   set object = one.object, "
            "       names = array_append(array_remove(kept.names, kept.object), kept.object) "
            "  from one where kept.id = one.id",
            values,
        )
        cursor.execute(
            _WAF_SCOPE + " insert into waf_exception "  # noqa: S608 - literals of this file
            "       (cluster, object, rule_id, scope, made_at) "
            "select cluster, object, rule, kept_as, since from scope "
            "    on conflict (cluster, object, scope) do nothing",
            values,
        )


def waf_oldest_hour(connection: Connection[Any]) -> datetime | None:
    """The oldest hour the WAF's counts hold, of any cluster."""

    with connection.cursor() as cursor:
        cursor.execute("select min(hour) from waf_finding_path")
        row = cursor.fetchone()
    return row[0] if row is not None else None


def waf_keep_counted(
    connection: Connection[Any],
    *,
    scopes: Sequence[CounterScope],
    since: datetime,
    until: datetime,
) -> None:
    """Keep what the exceptions let through between two times, before its hours go (0147).

    Written over with the larger figure, so it can be run at any time and any
    number of times.
    """

    if not scopes:
        return
    values = {
        "scopes": _each_scope(scopes),
        "from": since,
        "until": until,
        "most": WAF_KEPT_CLIENTS,
    }
    with connection.cursor() as cursor:
        cursor.execute(
            _WAF_LIVE + "insert into waf_exception_day as kept "  # noqa: S608 - literals of this file
            "       (exception_id, object, counter, day, requests, last_seen) "
            "select held.kept_id, live.name, scope.counter, live.day, live.requests, live.last_seen "
            "  from live join held using (id) join scope using (id) "
            "    on conflict (exception_id, object, counter, day) do update "
            "       set requests = greatest(kept.requests, excluded.requests), "
            "           last_seen = greatest(kept.last_seen, excluded.last_seen) "
            "     where excluded.requests > kept.requests or excluded.last_seen > kept.last_seen",
            values,
        )
        cursor.execute(
            _WAF_LIVE + ", fresh as ("  # noqa: S608 - literals of this file
            "  select held.kept_id, live_client.client, "
            "         row_number() over (partition by held.kept_id order by live_client.client) "
            "           as place "
            "    from live_client join held using (id) "
            "   where not exists (select 1 from waf_exception_client c "
            "                      where c.exception_id = held.kept_id "
            "                        and c.client = live_client.client)"
            ") "
            "insert into waf_exception_client (exception_id, client) "
            "select kept_id, client from fresh "
            " where place + (select count(*) from waf_exception_client c "
            "                 where c.exception_id = fresh.kept_id) <= %(most)s "
            "    on conflict do nothing",
            values,
        )


@dataclass(frozen=True, slots=True)
class WafCountedPart:
    """What a counter counted on one part of the request and one path (B597)."""

    field: str
    path: str
    requests: int


WAF_COUNTED_PARTS = 500


class WafCountedParts(list[WafCountedPart]):
    """The parts a counter counted, busiest first, and what the cap left out.

    `unlisted` is the requests of the parts beyond `WAF_COUNTED_PARTS`, so that
    the total a page says is all the counter saw, and a figure taken from the
    list is known to be a lower bound where there are any.
    """

    unlisted: int = 0


def waf_counted_parts(
    connection: Connection[Any], *, scope: CounterScope, since: datetime
) -> WafCountedParts:
    """What the exception's counter counted since then, per part of the request and path.

    Within what the exception covers (`CounterScope`), the busiest first and at
    most `WAF_COUNTED_PARTS`: what *Edit* offers to narrow the exception to. The
    root is counted as `/` and `//`; it is one path here. A part is one however
    its field is spelt (`proxy_model.waf_field_key`, grouped before the cap), shown
    as the spelling with the most requests.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "with per as ("
            "  select field, case when path = '//' then '/' else path end as path, "
            "         sum(requests)::bigint as n "
            "    from waf_finding_path "
            "   where cluster = %(cluster)s and rule_id = %(counter)s "
            "     and object in (select %(object)s union select unnest(names) from waf_exception "
            "                     where cluster = %(cluster)s and object = %(object)s "
            "                       and scope = decode(%(kept_as)s, 'hex')) "
            "     and hour >= date_trunc('hour', %(since)s, 'UTC') "
            "     and (%(field)s = '' or lower(field) = lower(%(field)s)) "
            "     and (cardinality(%(patterns)s::text[]) = 0 or path ~ any(%(patterns)s::text[])) "
            "   group by field, 2"
            "), spelling as ("
            "  select distinct on (lower(field)) lower(field) as fkey, field "
            "    from (select field, sum(n) as n from per group by field) spelt "
            "   order by lower(field), n desc, field"
            "), grouped as ("
            "  select lower(field) as fkey, path, sum(n)::int as n from per "
            "   group by lower(field), path order by sum(n) desc, lower(field), path "
            "   limit %(limit)s"
            ") "
            "select spelling.field, grouped.path, grouped.n, "
            "       (select coalesce(sum(n), 0)::int from per) "
            "  from grouped join spelling using (fkey) "
            " order by grouped.n desc, spelling.field, grouped.path",
            {
                "cluster": scope.cluster,
                "object": scope.object,
                "counter": scope.counter,
                "kept_as": scope.kept_as,
                "since": _from(scope, since),
                "field": scope.field,
                "patterns": _path_regexes(scope.paths) if scope.paths else [],
                "limit": WAF_COUNTED_PARTS,
            },
        )
        rows = cursor.fetchall()
    found = WafCountedParts(WafCountedPart(field, path, n) for field, path, n, _ in rows)
    found.unlisted = max(0, rows[0][3] - sum(part.requests for part in found)) if rows else 0
    return found


def deploys_carrying(
    connection: Connection[Any], *, cluster: str, moments: Sequence[datetime]
) -> dict[datetime, datetime]:
    """For each saved moment with a known carrying deploy, the latest finished deploy.

    The moment is when an exception was saved, which is not when it was
    published: a deploy in between rolls out the version before it (review
    26-10-11). So first the publish that took it - the first `changes_publish`
    created after the moment, which publishes everything saved for the cluster
    - and then the first deploy created after that publish finished, or that
    publish itself where it deployed (*Publish & deploy*, B257). A publish is
    one whose job was done or whose publish half was, as in `change_publishes`
    (review 26-10-13, D1). A deploy is `done` only,
    which is a deploy whose every node took the release and reloaded the WAF
    engine. A moment no such deploy has followed yet is left out, as is one
    published outside the job queue: unknown is not *Not working*.
    Once a carrying deploy is known, use the cluster's latest finished deploy
    as the lower bound. A revert can restore an exception with its old save
    time, and matches while it was absent must not count against it.
    """

    if not moments:
        return {}
    with connection.cursor() as cursor:
        cursor.execute(
            "with latest as ("
            "  select max(finished_at) as at from job "
            "   where cluster = %(cluster)s and state = 'done' "
            "     and (operation = 'deploy' or (operation = 'changes_publish' "
            "          and payload->>'deploy' = 'true'))"
            "), carrying as ("
            "select moment, ("
            "  select min(deployed.finished_at) from job deployed "
            "   where deployed.cluster = %(cluster)s and deployed.state = 'done' "
            "     and ((deployed.operation = 'deploy' and deployed.created_at >= published.at) "
            "          or (deployed.operation = 'changes_publish' "
            "              and deployed.payload->>'deploy' = 'true' "
            "              and deployed.created_at >= moment "
            "              and deployed.finished_at >= published.at))"
            ") as done from unnest(%(moments)s::timestamptz[]) as asked(moment) "
            "cross join lateral ("
            "  select min(finished_at) as at from job "
            "   where cluster = %(cluster)s "
            "     and (state = 'done' or result->'publish'->>'outcome' = 'done') "
            "     and operation = 'changes_publish' and created_at >= moment"
            ") published) "
            "select moment, greatest(done, latest.at) from carrying cross join latest "
            "where done is not null",
            {"cluster": cluster, "moments": list(moments)},
        )
        return {moment: done for moment, done in cursor.fetchall() if done is not None}


def waf_verdicts(
    connection: Connection[Any], *, clusters: Sequence[str], since: datetime
) -> dict[tuple[str, str], tuple[int, int]]:
    """Per cluster and object: requests the engine judged an attack, and their clients.

    Read from the traffic record (`crs:log` or `crs:deny`, 0051; `vpatch:log` or
    `vpatch:deny` for a virtual patch, B628) and the engine's transaction ID that
    names the object (`<object>.p<level>.<uuid>`, B557; `<object>.<uuid>` before
    it, 0052; `<object>.v.<uuid>` where only the patches were asked).
    """

    with connection.cursor() as cursor:
        cursor.execute(
            sql.SQL(
                "select cluster, split_part(waf_id, '.', 1), count(*)::int, "
                "       count(distinct client)::int "
                "  from traffic_log_read "
                " where cluster = any(%(clusters)s) and occurred_at >= %(since)s and {} "
                " group by 1, 2"
            ).format(sql.SQL(traffic_logs.WAF_JUDGED)),
            {"clusters": list(clusters), "since": since},
        )
        return {(row[0], row[1]): (row[2], row[3]) for row in cursor.fetchall()}


def waf_observed(
    connection: Connection[Any], *, clusters: Sequence[str], since: datetime
) -> dict[tuple[str, str], tuple[int, int]]:
    """Per cluster and object: requests let through that only an observed level found something in (B557).

    HAProxy writes `crs:observe` on the record exactly then - rules named, a
    score of 0 - so a request refused for a lower level is counted as refused,
    and one with nothing found is not counted at all. Read as `waf_verdicts`
    reads its records, through the same index on `rule`.
    """

    with connection.cursor() as cursor:
        cursor.execute(
            "select cluster, split_part(waf_id, '.', 1), count(*)::int, "
            "       count(distinct client)::int "
            "  from traffic_log_read "
            " where cluster = any(%(clusters)s) and occurred_at >= %(since)s "
            "   and rule = 'crs:observe' and waf_id <> '' "
            " group by 1, 2",
            {"clusters": list(clusters), "since": since},
        )
        return {(row[0], row[1]): (row[2], row[3]) for row in cursor.fetchall()}


def waf_request_count(
    connection: Connection[Any],
    *,
    clusters: Sequence[str],
    since: datetime,
    waf: str = "hits",
    owned: Sequence[traffic_logs.Claim] | None = None,
) -> int:
    """Requests a rule met (an access rule or the engine), the WAF page's Requests tab.

    The same rows the tab lists for its *Show* (`waf`: `hits`, `crs`,
    `patches` or `observed`, by `traffic_logs.waf_condition`, review 2026-12-06 R04),
    counted over the page's days; each partition's partial index on
    `occurred_at` (0050) answers it. `owned` narrows to one object, as it does
    the list.
    """

    narrowed = traffic_logs.waf_condition(waf)
    condition, parameters = narrowed if narrowed is not None else ("true", ())
    theirs, values = (
        traffic_logs.owned_condition(owned) if owned is not None else (sql.SQL("true"), [])
    )
    with connection.cursor() as cursor:
        cursor.execute(
            sql.SQL(
                "select count(*)::int from traffic_log_read "
                "where cluster = any(%s) and occurred_at >= %s and {} and {}"
            ).format(sql.SQL(condition), theirs),
            [list(clusters), since, *parameters, *values],
        )
        row = cursor.fetchone()
        return int(row[0]) if row is not None else 0
