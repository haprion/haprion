"""A WAF match above the object's blocking level is kept as observed (B557).

An object can observe a higher level than it blocks at: the rules up to that
level run and log, and only those up to the blocking level count towards a
refusal. The collector tells which a match was from the engine's own line -
the rule's `paranoia-level/N` tag against the blocking level HAProxy wrote
into the transaction ID for that request - and stores it with the match.

The counts the WAF page reads keep it in their key, so a rule that was observed
in one hour and blocking in the next, after the level was raised, is two rows
and each stays what it was. The rows from before are blocking, as they were.
Adding a column with a constant default rewrites nothing; the two keys are
rebuilt on the counts, which are a few rows per rule and hour.

Older code does not name the column and reads the counts as before, so a
rollback to it is safe.

Revision ID: 0129
Revises: 0128
"""

from __future__ import annotations

from alembic import op

revision = "0129"
down_revision = "0128"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds a column with a default to `waf_match` and the two counts; 1.3.7's collector "
    "does not write it and its web reads the counts by rule and field, summing both rows"
)


COLUMNS = """
alter table waf_match add column observed boolean not null default false;
grant insert(observed) on table waf_match to app_collector;

alter table waf_finding_path add column observed boolean not null default false;
alter table waf_finding_path drop constraint waf_finding_path_pkey;
alter table waf_finding_path add constraint waf_finding_path_pkey
    primary key (cluster, object, rule_id, field, hour, path, observed);
grant select(observed) on table waf_finding_path to app_web;

alter table waf_finding_client add column observed boolean not null default false;
alter table waf_finding_client drop constraint waf_finding_client_pkey;
alter table waf_finding_client add constraint waf_finding_client_pkey
    primary key (cluster, object, rule_id, field, hour, client, path, observed);
grant select(observed) on table waf_finding_client to app_web;
"""

TRIGGER_FUNCTION = """
create or replace function public.waf_finding_add() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$ begin
    insert into waf_finding_path as kept
           (cluster, object, rule_id, field, hour, path, observed, requests, last_seen, matched)
    select cluster, object, rule_id, field, date_trunc('hour', occurred_at, 'UTC'), path, observed,
           count(distinct request_id), max(occurred_at),
           (array_agg(matched order by occurred_at desc))[1]
      from added
     group by 1, 2, 3, 4, 5, 6, 7
    on conflict (cluster, object, rule_id, field, hour, path, observed) do update
       set requests = kept.requests + excluded.requests,
           matched = case when excluded.last_seen >= kept.last_seen
                          then excluded.matched else kept.matched end,
           last_seen = greatest(kept.last_seen, excluded.last_seen);

    insert into waf_finding_client (cluster, object, rule_id, field, hour, client, path, observed)
    select distinct cluster, object, rule_id, field,
           date_trunc('hour', occurred_at, 'UTC'), client,
           case when rule_id < 900000 then path else '' end, observed
      from added
    on conflict do nothing;
 return null; end; $$;

revoke all on function public.waf_finding_add() from public;
"""


def upgrade() -> None:
    op.execute(COLUMNS)
    op.execute(TRIGGER_FUNCTION)
