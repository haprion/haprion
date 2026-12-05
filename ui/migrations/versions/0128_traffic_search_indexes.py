"""The traffic log's search finds a rule, a backend and a hostname through an index (review 2026-12-05, R04).

A search term is also asked of a row's rule name (B550) and, for an object's
name, of its backend and its hostname (B550, B553). With only 0030's text index
and 0123's btree on the rule's time, those branches were read row by row, and
the whole search with them: 150 to 230 ms at 1.4 million rows, where the
branches that had an index took under 2 ms. Each now has one, per partition:

* `_rule_name`, a trigram index on the rule name, for the rows that have one
  (`rule ilike`); the same rows 0123's `_rule` holds, which is by time;
* `_backend`, for `backend = any(...)`;
* `_host` and `_host_trgm`, on the host without its port and in ASCII lower
  case, the expression `traffic_logs.HOST_PART` asks: the first for the exact
  names (`= any(...)`), the second for a wildcard's (`~ any(...)`), which a
  btree index cannot serve.

`traffic_log_partition()` makes them for the days made from now on, and this
makes them for the days that exist, oldest first, as 0123 did. The four take
about 2.2 s per million rows together (PostgreSQL 18.6, default
`maintenance_work_mem`, 1 and 4 million realistic rows in one day, in memory
and so without disk waits). The builds run in the migration's one transaction
and hold each day's writes until it commits. The existing days come oldest first,
so the days a collector writes to are built late; the empty days the
retention timer makes ahead follow and take no time. A collector insert
against a day being built waits, is cancelled by its 15 s `statement_timeout`
and is read again from its checkpoint, which only moves after a commit: late,
not lost.

Revision ID: 0128
Revises: 0127
"""

from __future__ import annotations

from alembic import op

revision = "0128"
down_revision = "0127"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it only makes four more indexes per partition, which nothing in 1.3.7's web, collector "
    "or retention names or needs; the partition function it replaces makes every index it "
    "made before"
)

#
# The same text as `traffic_logs.HOST_PART`, which a test holds equal: the
# planner uses an expression index only for the same expression.
#
HOST_PART = (
    "translate(split_part(host, ':', 1), "
    "'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')"
)
# Inside a plpgsql string literal, each quote is doubled.
_QUOTED = HOST_PART.replace("'", "''")

PARTITION_FUNCTION = r"""
create or replace function public.traffic_log_partition(day date) returns text
    language plpgsql
    as $$
    declare
        partition text := format('traffic_log_%s', to_char(day, 'YYYYMMDD'));
    begin
        execute format(
            'create table if not exists %I partition of traffic_log '
            'for values from (%L) to (%L)',
            partition, day, day + 1
        );
        execute format(
            'create index if not exists %I on %I using gin '
            '((host || '' '' || path || '' '' || backend) gin_trgm_ops)',
            partition || '_search', partition
        );
        execute format(
            'create index if not exists %I on %I (occurred_at) where rule <> ''''',
            partition || '_rule', partition
        );
        execute format(
            'create index if not exists %I on %I (cluster, occurred_at desc, request_number desc)',
            partition || '_cluster', partition
        );
        execute format(
            'create index if not exists %I on %I (traffic_log_client_inet(client))',
            partition || '_client', partition
        );
        execute format(
            'create index if not exists %I on %I using brin (inserted_at) '
            'with (autosummarize = on)',
            partition || '_inserted', partition
        );
        execute format(
            'create index if not exists %I on %I (request_id) where request_id <> ''''',
            partition || '_request_id', partition
        );
        execute format(
            'create index if not exists %I on %I (tls)',
            partition || '_tls', partition
        );
        execute format(
            'create index if not exists %I on %I (http)',
            partition || '_http', partition
        );
        execute format(
            'create index if not exists %I on %I using gin (rule gin_trgm_ops) '
            'where rule <> ''''',
            partition || '_rule_name', partition
        );
        execute format(
            'create index if not exists %I on %I (backend)',
            partition || '_backend', partition
        );
        execute format(
            'create index if not exists %I on %I ((@HOST@))',
            partition || '_host', partition
        );
        execute format(
            'create index if not exists %I on %I using gin ((@HOST@) gin_trgm_ops)',
            partition || '_host_trgm', partition
        );
        return partition;
    end;
    $$
""".replace("@HOST@", _QUOTED)

EXISTING_PARTITIONS = r"""
do $$
declare
    child regclass;
    name text;
begin
    for child in
        select inhrelid::regclass from pg_inherits where inhparent = 'traffic_log'::regclass
        order by inhrelid::regclass::text
    loop
        name := substring(child::text from '[^.]+$');
        execute format(
            'create index if not exists %I on %s using gin (rule gin_trgm_ops) '
            'where rule <> ''''',
            name || '_rule_name', child
        );
        execute format('create index if not exists %I on %s (backend)', name || '_backend', child);
        execute format(
            'create index if not exists %I on %s ((@HOST@))',
            name || '_host', child
        );
        execute format(
            'create index if not exists %I on %s using gin ((@HOST@) gin_trgm_ops)',
            name || '_host_trgm', child
        );
    end loop;
end;
$$
""".replace("@HOST@", _QUOTED)


def upgrade() -> None:
    op.execute(PARTITION_FUNCTION)
    op.execute(EXISTING_PARTITIONS)
