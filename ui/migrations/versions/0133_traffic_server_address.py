"""Where a request went, as HAProxy connected, kept with its record (review 26-12-12, A1).

A record named its server by its place in the pool (`s2`), and the page, the
export, the API and the search read that against today's configuration: a
change of the pool since gave the place to another machine, and the record
named it. The node now logs the address and port it connected to, and the
collector keeps them as `server_address` (`192.0.2.10:8080`, `[2001:db8::1]:8080`);
a record from before has none, and is read against the configuration as before.

The column is added empty, which rewrites nothing. Its check is added
`not valid` and left so: every row before it has no address, so there is
nothing to read (`test_migration_locks`). The search finds an address as text,
through a trigram index on each day that holds only rows with one. The
partition function makes it for the days made from now on; for the days that
exist it is built after this transaction has committed, one day at a time and
`concurrently`, which lets the web read and the collector write while it is
built. On a day from before every row is empty, so it reads the day once and
stores nothing (18 ms for 400 000 rows, PostgreSQL 18, 26-12-12). A build that
stopped leaves an invalid index; it is dropped and made again.

`traffic_log_read` gets the column at its end.

Revision ID: 0133
Revises: 0132
"""

from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0133"
down_revision = "0132"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds an empty column, its grant and an index per day; 1.3.8's collector does not "
    "write the column, its web reads the view by name, and the partition function it "
    "replaces made every index this one makes but the new"
)

COLUMN = r"""
alter table traffic_log add column server_address text;
alter table traffic_log add constraint traffic_log_server_address_length
    check (char_length(server_address) <= 64) not valid;
grant insert (server_address) on table traffic_log to app_collector;
create or replace view traffic_log_read as
select cluster, node, occurred_at, request_number, client, method, host, path, frontend,
       backend, server, status, request_time, queue_time, connect_time, response_time,
       total_time, bytes, rule, waf_rules, waf_score, waf_id, termination, event_id,
       inserted_at, request_id, tls, http, server_address
  from traffic_log;
"""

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
        execute format(
            'create index if not exists %I on %I using gin (server_address gin_trgm_ops) '
            'where server_address is not null',
            partition || '_server_address', partition
        );
        return partition;
    end;
    $$
""".replace("@HOST@", _QUOTED)


def upgrade() -> None:
    op.execute(COLUMN)
    op.execute(PARTITION_FUNCTION)
    with op.get_context().autocommit_block():
        connection = op.get_bind()
        days = connection.execute(
            text(
                "select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid"
                " where i.inhparent = 'traffic_log'::regclass order by c.relname"
            )
        ).scalars()
        for day in list(days):
            index = f"{day}_server_address"
            invalid = connection.execute(
                text(
                    "select not i.indisvalid from pg_index i join pg_class c on c.oid = i.indexrelid"
                    " where c.relname = :index"
                ),
                {"index": index},
            ).scalar()
            if invalid:
                connection.execute(text(f'drop index concurrently if exists "{index}"'))
            connection.execute(
                text(
                    f'create index concurrently if not exists "{index}" on "{day}"'
                    " using gin (server_address gin_trgm_ops) where server_address is not null"
                )
            )
