"""When each pool was last asked for something, and by whom, kept without a time limit.

*Proxies > No traffic* asks which proxies nobody has used for up to a year. The
traffic log keeps a week and the hourly sums a month, so the answer is kept
apart: one row a pool and source, written by a trigger as the rows it comes
from are, so no day the retention drops takes it along.

`log` is the newest request in the traffic log that got through to the pool,
with its visitor. A request refused in the frontend carries the frontend's name
as its backend, and one refused in the pool has no server and a termination
that starts with P.

`counter` is the newest sample in which the pool's counters say it was used,
for what the log does not hold: tcp, dns and syslog, a cluster that sends no
log, and the visitors a proxy does not log. The pool's own request counter
rises for a request it refused, so the servers' rows are read, and from the
pool's row only what a refusal does not touch: answers other than 4xx, and
connections no server took. `after_at` is the sample before, so the request
came between the two. The first row a pool gets says since when it is counted.

A renamed pool's rows are copied to its new name as the rename is written down
(`pool_last_request_follow`): the old name may be given to another pool the day
after. A name given out again starts with nothing, for the same reason, and what
the nodes went on writing under it until the rename was deployed goes to the
renamed pool. The old rows are read before any is written, since two pools may
change names with each other in one publish.

Revision ID: 0143
Revises: 0142
"""

from __future__ import annotations

from alembic import op

revision = "0143"
down_revision = "0142"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "1.4.2 neither reads nor writes the table; its triggers fill it from the rows 1.4.2 writes"
)

TABLE = """
create table public.pool_last_request (
    cluster text not null,
    backend text not null,
    source text not null,
    counted_from timestamp with time zone not null,
    after_at timestamp with time zone,
    last_at timestamp with time zone,
    client text,
    constraint pool_last_request_pkey primary key (cluster, backend, source),
    constraint pool_last_request_source check (source in ('log', 'counter')),
    constraint pool_last_request_last check (last_at is not null or (after_at is null and client is null))
);
grant select (cluster, backend, source, counted_from, after_at, last_at, client)
    on table public.pool_last_request to app_web;
"""

COLUMNS = "(cluster, backend, source, counted_from, after_at, last_at, client)"

#
# The newest request wins, and the earliest day counted from: rows arrive out
# of order when a node's log is fetched late.
#
KEEP = """
    on conflict (cluster, backend, source) do update
       set counted_from = least(kept.counted_from, excluded.counted_from),
           after_at = case when excluded.last_at > coalesce(kept.last_at, '-infinity')
                           then excluded.after_at else kept.after_at end,
           client = case when excluded.last_at > coalesce(kept.last_at, '-infinity')
                         then excluded.client else kept.client end,
           last_at = greatest(kept.last_at, excluded.last_at)
     where excluded.last_at > coalesce(kept.last_at, '-infinity')
        or excluded.counted_from < kept.counted_from
"""

GOT_THROUGH = "backend <> frontend and not (server = '<NOSRV>' and termination like 'P%')"

USED = """case when member = 'BACKEND'
            then coalesce(delta_hrsp_2xx, 0) > 0 or coalesce(delta_hrsp_3xx, 0) > 0
              or coalesce(delta_hrsp_5xx, 0) > 0 or coalesce(delta_econ, 0) > 0
              or coalesce(delta_dns_queries, 0) > coalesce(delta_dns_refused, 0)
              or coalesce(delta_syslog_messages, 0) > 0
            else coalesce(delta_req_tot, 0) > 0 or coalesce(delta_bin, 0) > 0
              or coalesce(delta_bout, 0) > 0
       end"""

#
# Every statement takes its rows in one order, by the bytes of the name, so
# that two writers meeting on them wait for each other and never in a circle.
#
IN_ORDER = 'order by cluster collate "C", backend collate "C"'

TRIGGERS = f"""
create function public.pool_last_request_from_log() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$
    begin
        insert into pool_last_request as kept {COLUMNS}
        select cluster, backend, 'log', earliest, null, occurred_at, nullif(client, '')
          from (
            select distinct on (cluster, backend)
                   cluster, backend, occurred_at, client,
                   min(occurred_at) over (partition by cluster, backend) as earliest
              from added
             where {GOT_THROUGH}
             order by cluster, backend, occurred_at desc
          ) as newest
         {IN_ORDER}
        {KEEP};
        return null;
    end;
    $$;
revoke all on function public.pool_last_request_from_log() from public;
create trigger pool_last_request_from_log after insert on public.traffic_log
    referencing new table as added
    for each statement execute function public.pool_last_request_from_log();

create function public.pool_last_request_from_counters() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$
    begin
        insert into pool_last_request as kept {COLUMNS}
        select cluster, backend, 'counter', min(coalesce(previous_at, observed_at)),
               min(previous_at) filter (where used), max(observed_at) filter (where used), null
          from (select cluster, backend, previous_at, observed_at, {USED} as used from added) as read
         group by cluster, backend
         {IN_ORDER}
        {KEEP};
        return null;
    end;
    $$;
revoke all on function public.pool_last_request_from_counters() from public;
create trigger pool_last_request_from_counters after insert on public.metric_backend_member
    referencing new table as added
    for each statement execute function public.pool_last_request_from_counters();

create function public.pool_last_request_follow(
    of_cluster text, old_names text[], new_names text[], given_again text[], given_to text[]
) returns void
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$
    declare
        moved pool_last_request[];
        one pool_last_request;
    begin
        perform 1 from pool_last_request
          where cluster = of_cluster
            and backend = any(old_names || new_names || given_again || given_to)
          {IN_ORDER}, source
            for update;
        select array_agg(row(held.cluster, pair.new_name, held.source, held.counted_from,
                             held.after_at, held.last_at, held.client)::pool_last_request)
          into moved
          from pool_last_request as held
          join unnest(old_names || given_again, new_names || given_to)
               as pair(old_name, new_name)
            on pair.old_name = held.backend
         where held.cluster = of_cluster;
        delete from pool_last_request
         where cluster = of_cluster and backend = any(new_names || given_again);
        foreach one in array coalesce(moved, '{{}}') loop
            insert into pool_last_request as kept {COLUMNS}
            values (one.cluster, one.backend, one.source, one.counted_from, one.after_at,
                    one.last_at, one.client)
            {KEEP};
        end loop;
    end;
    $$;
revoke all on function public.pool_last_request_follow(text, text[], text[], text[], text[])
    from public;
grant execute on function public.pool_last_request_follow(text, text[], text[], text[], text[])
    to app_worker, app_poller;
"""  # noqa: S608 - literals of this file

#
# What there is already: a month of hourly sums and the log's own days. The
# triggers are in place first, so nothing written meanwhile falls between. What
# a name did before it was given out again was the renamed pool's; while it has
# not been given out, the page follows the rename itself.
#
BEFORE_GIVEN_AGAIN = """exists (
           select 1 from public.metric_backend_alias as given
            where given.cluster = {rows}.cluster and given.old_name = {rows}.backend
              and {rows}.{at} < given.reused_at)"""

FROM_HOURS = f"""
insert into public.pool_last_request as kept {COLUMNS}
select cluster, backend, 'counter', min(first_previous_at),
       (array_agg(first_previous_at order by last_observed_at desc) filter (where used))[1],
       max(last_observed_at) filter (where used), null
  from (
    select cluster, backend, first_previous_at, last_observed_at, {USED} as used
      from public.metric_backend_hour_delta as hours
     where not {BEFORE_GIVEN_AGAIN.format(rows="hours", at="last_observed_at")}
    union all
    select hours.cluster, alias.new_name, first_previous_at, last_observed_at, {USED}
      from public.metric_backend_hour_delta as hours
      join public.metric_backend_alias as alias
        on alias.cluster = hours.cluster and alias.old_name = hours.backend
       and hours.last_observed_at < alias.reused_at
  ) as read
 group by cluster, backend
{KEEP};
"""  # noqa: S608 - literals of this file

FROM_LOG = f"""
insert into public.pool_last_request as kept {COLUMNS}
select distinct on (newest.cluster, newest.name)
       newest.cluster, newest.name, 'log', newest.earliest, null::timestamptz,
       newest.latest, nullif(log.client, '')
  from (
    select cluster, backend, backend as name,
           min(occurred_at) as earliest, max(occurred_at) as latest
      from public.traffic_log as log
     where {GOT_THROUGH}
       and not {BEFORE_GIVEN_AGAIN.format(rows="log", at="occurred_at")}
     group by cluster, backend
    union all
    select log.cluster, log.backend, alias.new_name, min(occurred_at), max(occurred_at)
      from public.traffic_log as log
      join public.metric_backend_alias as alias
        on alias.cluster = log.cluster and alias.old_name = log.backend
       and log.occurred_at < alias.reused_at
     where {GOT_THROUGH}
     group by log.cluster, log.backend, alias.new_name
  ) as newest
  join public.traffic_log as log
    on log.occurred_at = newest.latest and log.cluster = newest.cluster
   and log.backend = newest.backend
 order by newest.cluster, newest.name, newest.latest desc
{KEEP};
"""  # noqa: S608 - literals of this file


def upgrade() -> None:
    op.execute(TABLE)
    op.execute(TRIGGERS)
    op.execute(FROM_HOURS)
    op.execute(FROM_LOG)
