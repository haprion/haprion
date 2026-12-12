"""Connections that failed before a request, kept apart from the traffic log (B570, B575).

A TLS handshake that did not complete, or an HTTP request HAProxy could not
read, is a record of its own in the structured stream (`event: error`). The
collector writes it here and not into `traffic_log`: it has no method, path or
backend, and every reader of the traffic log counts requests.

`connection_error` is partitioned by day like the traffic log, made ahead and
dropped by `haprion-retention` in the same window and the same space budget,
and a repeat of a row already there is turned away by a trigger, as there. The
web reads it through `connection_error_read`, for the reason it reads the
traffic log through a view.

A scanner can fail thousands of handshakes a minute, so the collector keeps at
most a fixed number a minute per node (`traffic_collector.CONNECTION_ERRORS_PER_MINUTE`)
and counts the rest in `connection_error_minute`, which the page reads to say
how many it did not keep. That table holds a row per node and minute that had
any, and is cleared in the traffic window by `haprion-retention`.

`traffic_log.termination` takes a lowercase first letter (26-12-10): HAProxy
writes a timeout that ran out as `c` or `s`, and `cD` or `sH` was refused and
kept as no termination at all, so the page's words for them never showed.

Revision ID: 0130
Revises: 0129
"""

from __future__ import annotations

from alembic import op

revision = "0130"
down_revision = "0129"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds tables 1.3.8's code never names, whose collector counts an error record as "
    "unreadable, and widens a check on `traffic_log.termination` that 1.3.8 writes within"
)


#
# Added `not valid` and validated by 0131, after this transaction has committed
# (review 26-12-12, D2): validated here, PostgreSQL read every row of every
# day's partition under the lock that keeps the web's reads and the collector's
# writes out. `not valid` reads nothing - the rows already there passed the
# narrower check this one widens - and the new check holds every row from now.
#
TERMINATION = r"""
alter table traffic_log drop constraint traffic_log_termination_shape;
alter table traffic_log add constraint traffic_log_termination_shape
    check (termination ~ '^([A-Za-z-][A-Z-])?$') not valid;
"""

TABLES = r"""
create table connection_error (
    event_id bytea not null
        constraint connection_error_event_id_shape check (octet_length(event_id) = 32),
    cluster text not null
        constraint connection_error_cluster_shape check (cluster ~ '^[a-z][a-z0-9-]{0,62}$'),
    node text not null
        constraint connection_error_node_shape check (node ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'),
    occurred_at timestamp with time zone not null,
    client text not null
        constraint connection_error_client_length check (char_length(client) <= 64),
    client_port integer not null
        constraint connection_error_client_port_range check (client_port between 0 and 65535),
    frontend text not null
        constraint connection_error_frontend_length check (char_length(frontend) <= 128),
    address text not null
        constraint connection_error_address_length check (char_length(address) <= 64),
    port integer not null
        constraint connection_error_port_range check (port between 0 and 65535),
    name text not null
        constraint connection_error_name_length check (char_length(name) <= 255),
    error text not null
        constraint connection_error_error_length check (char_length(error) <= 128),
    error_code integer not null
        constraint connection_error_error_code_range check (error_code between 0 and 65535),
    tls_error text not null
        constraint connection_error_tls_error_length check (char_length(tls_error) <= 256),
    handshake_time integer not null
        constraint connection_error_handshake_time_range check (handshake_time >= -1),
    status integer not null
        constraint connection_error_status_range check (status between 0 and 999),
    termination text not null
        constraint connection_error_termination_shape check (termination ~ '^([A-Za-z-][A-Z-])?$'),
    offered_versions text not null
        constraint connection_error_offered_versions_shape
        check (offered_versions ~ '^([0-9A-F]{4}){0,32}$'),
    offered_ciphers text not null
        constraint connection_error_offered_ciphers_length check (char_length(offered_ciphers) <= 8192),
    inserted_at timestamp with time zone default statement_timestamp() not null,
    constraint connection_error_pkey primary key (occurred_at, event_id)
) partition by range (occurred_at);

create function public.connection_error_ignore_duplicate() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$
    begin
        if exists (
            select 1 from connection_error
             where occurred_at = new.occurred_at and event_id = new.event_id
        ) then
            return null;
        end if;
        return new;
    end;
    $$;

revoke all on function public.connection_error_ignore_duplicate() from public;

create trigger connection_error_duplicate before insert on public.connection_error
    for each row execute function public.connection_error_ignore_duplicate();

create function public.connection_error_partition(day date) returns text
    language plpgsql
    as $$
    declare
        partition text := format('connection_error_%s', to_char(day, 'YYYYMMDD'));
    begin
        execute format(
            'create table if not exists %I partition of connection_error '
            'for values from (%L) to (%L)',
            partition, day, day + 1
        );
        execute format(
            'create index if not exists %I on %I (cluster, occurred_at desc)',
            partition || '_cluster', partition
        );
        execute format(
            'create index if not exists %I on %I (cluster, node, occurred_at)',
            partition || '_node', partition
        );
        --
        -- The search, as the traffic log's (0030, 0111, 0117): the text a term
        -- is looked for in, byte for byte the expression `traffic_logs` asks
        -- with; the client's address; the time a row was stored, for a read
        -- that follows the log.
        --
        execute format(
            'create index if not exists %I on %I using gin '
            '((name || '' '' || error || '' '' || tls_error) gin_trgm_ops)',
            partition || '_search', partition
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
        return partition;
    end;
    $$;

select connection_error_partition(day::date)
  from generate_series(current_date - 6, current_date + 7, interval '1 day') as day;

create table connection_error_minute (
    cluster text not null
        constraint connection_error_minute_cluster_shape check (cluster ~ '^[a-z][a-z0-9-]{0,62}$'),
    node text not null
        constraint connection_error_minute_node_shape
        check (node ~ '^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'),
    minute timestamp with time zone not null
        constraint connection_error_minute_whole check (minute = date_trunc('minute', minute)),
    kept integer not null default 0 constraint connection_error_minute_kept_range check (kept >= 0),
    dropped integer not null default 0
        constraint connection_error_minute_dropped_range check (dropped >= 0),
    primary key (cluster, node, minute)
);

create view connection_error_read as
select cluster, node, occurred_at, client, client_port, frontend, address, port, name, error,
       error_code, tls_error, handshake_time, status, termination, offered_versions,
       offered_ciphers, event_id, inserted_at
  from connection_error;

grant insert (event_id, cluster, node, occurred_at, client, client_port, frontend, address,
              port, name, error, error_code, tls_error, handshake_time, status, termination,
              offered_versions, offered_ciphers)
    on table connection_error to app_collector;
grant select, insert, update (kept, dropped) on table connection_error_minute to app_collector;
grant select on table connection_error_read to app_web;
grant select on table connection_error_minute to app_web;
"""


def upgrade() -> None:
    op.execute(TERMINATION)
    op.execute(TABLES)
