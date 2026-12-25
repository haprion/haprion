"""The last request of a pool is no longer one from an address under *Not logged from*.

*Not logged from* names the monitors of a cluster. Their answered checks are not
in the traffic log at all, but a check that is refused, or finds a service down,
is - and became the pool's newest request, in place of the last visitor's
(0143). `pool_last_request_from_log` now passes over the addresses the cluster's
settings name, as the poller last read them. A row kept from before says a
monitor's address until a visitor comes; the page reads it for what it is.

Revision ID: 0145
Revises: 0144
"""

from __future__ import annotations

from alembic import op

revision = "0145"
down_revision = "0144"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = "1.5.1 reads the same table, and never asks why a request is not in it"

FROM_LOG = """
create or replace function public.pool_last_request_from_log() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$
    begin
        insert into pool_last_request as kept
               (cluster, backend, source, counted_from, after_at, last_at, client)
        select cluster, backend, 'log', earliest, null, occurred_at, nullif(client, '')
          from (
            select distinct on (cluster, backend)
                   cluster, backend, occurred_at, client,
                   min(occurred_at) over (partition by cluster, backend) as earliest
              from added
             where backend <> frontend and not (server = '<NOSRV>' and termination like 'P%')
               and not exists (
                   select 1
                     from cluster_settings as settings,
                          jsonb_array_elements_text(
                              case jsonb_typeof(settings.result -> 'not_logged_from')
                                  when 'array' then settings.result -> 'not_logged_from'
                                  else '[]' end
                          ) as monitor(network)
                    where settings.cluster = added.cluster
                      and traffic_log_client_inet(added.client) <<= monitor.network::inet)
             order by cluster, backend, occurred_at desc
          ) as newest
         order by cluster collate "C", backend collate "C"
            on conflict (cluster, backend, source) do update
               set counted_from = least(kept.counted_from, excluded.counted_from),
                   after_at = case when excluded.last_at > coalesce(kept.last_at, '-infinity')
                                   then excluded.after_at else kept.after_at end,
                   client = case when excluded.last_at > coalesce(kept.last_at, '-infinity')
                                 then excluded.client else kept.client end,
                   last_at = greatest(kept.last_at, excluded.last_at)
             where excluded.last_at > coalesce(kept.last_at, '-infinity')
                or excluded.counted_from < kept.counted_from;
        return null;
    end;
    $$;
"""


def upgrade() -> None:
    op.execute(FROM_LOG)
