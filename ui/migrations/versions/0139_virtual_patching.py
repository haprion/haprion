"""Virtual patching: its switch, its job, what the manager holds, and its matches (B628, B631).

`feature_switch` gets the row `virtual_patching`, off: nothing is fetched until
an admin turns it on. How often it is fetched is in the row's `remembered`
(`every_hours`), so the switch and the interval are one row, saved together and
compared with what root's file says.

`job_operation_allowed` takes `vpatch_apply`, which writes that file, and
`job_cluster_presence` names it among the operations queued with no cluster.

`vpatch_state` is one row: the settings as root's file has them, and what the
refresh timer last did. `vpatch_rule` is each patch in force, by the name its
exceptions and its matches use. The poller fills both from the manager's
reading; the web reads them.

A patch's match is kept under its name. `waf_match`, `waf_finding_path` and
`waf_finding_client` get `patch`, empty for the rule set's, and a match with a
patch has 0 for its rule: the number of a patch's rule is a digest of the
rule's text and another one after every change of it. The check on `rule_id`
says so; it is added `not valid`, which reads no row, and 0140 validates it.
The counts' keys take the column too, as they did `observed` (0129).

Older code reads the counts for the rule set's numbers and the exceptions'
counters, and 0 is neither, so it passes the patches' matches over.

Revision ID: 0139
Revises: 0138
"""

from __future__ import annotations

from alembic import op

revision = "0139"
down_revision = "0138"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds two tables, one switch row and a column with a default to `waf_match` and the two "
    "counts; 1.4.0 shows the switches it knows by name, its worker refuses a `vpatch_apply` job "
    "as an operation it does not know, and its web reads no count with 0 for its rule"
)

SWITCH = """
alter table public.feature_switch drop constraint feature_switch_name;
alter table public.feature_switch add constraint feature_switch_name check (name in (
    'cert_receivers', 'node_backups', 'cluster_colours', 'advanced_config', 'waf_engine',
    'virtual_patching', 'update_check'));
insert into public.feature_switch (name, enabled, remembered)
    values ('virtual_patching', false, '{"every_hours": 4}');
"""

OPERATIONS = """
alter table public.job drop constraint job_operation_allowed;
alter table public.job add constraint job_operation_allowed check (operation in (
    'backup_run'::text,
    'backup_schedule'::text,
    'blocklist_apply'::text,
    'bmc_install'::text,
    'cert_delete'::text,
    'cert_deploy'::text,
    'cert_import'::text,
    'cert_issue'::text,
    'cert_publish'::text,
    'cert_receiver'::text,
    'cert_request'::text,
    'cert_scep'::text,
    'cert_target'::text,
    'changes_publish'::text,
    'cluster_define'::text,
    'cluster_node'::text,
    'deploy'::text,
    'dns_profile_apply'::text,
    'dynamic_unblock'::text,
    'ndes_profile_apply'::text,
    'node_restore'::text,
    'node_restore_discard'::text,
    'node_restore_prepare'::text,
    'node_restore_preview'::text,
    'node_restore_status'::text,
    'path_list_apply'::text,
    'revert'::text,
    'server_state'::text,
    'vpatch_apply'::text
)) not valid;
alter table public.job drop constraint job_cluster_presence;
alter table public.job add constraint job_cluster_presence check ((operation in (
    'blocklist_apply'::text,
    'bmc_install'::text,
    'cert_delete'::text,
    'cert_import'::text,
    'cert_issue'::text,
    'cert_publish'::text,
    'cert_receiver'::text,
    'cert_request'::text,
    'cert_scep'::text,
    'cert_target'::text,
    'dns_profile_apply'::text,
    'ndes_profile_apply'::text,
    'path_list_apply'::text,
    'vpatch_apply'::text
)) = (cluster is null));
"""

STATE = """
create table public.vpatch_state (
    singleton boolean primary key default true
        constraint vpatch_state_singleton_check check (singleton),
    enabled boolean not null,
    every_hours integer not null
        constraint vpatch_state_every_hours_check check (every_hours in (1, 2, 4, 8, 12, 24)),
    attempted_at timestamp with time zone,
    fetched_at timestamp with time zone,
    failed_at timestamp with time zone,
    failure text not null
        constraint vpatch_state_failure_check check (failure in ('', 'source', 'rules')),
    error text not null
        constraint vpatch_state_error_check check (char_length(error) <= 500),
    version text not null
        constraint vpatch_state_version_check check (char_length(version) <= 64),
    taken_at timestamp with time zone,
    patches integer not null
        constraint vpatch_state_patches_check check (patches >= 0),
    rules integer not null
        constraint vpatch_state_rules_check check (rules >= 0),
    held_at timestamp with time zone,
    held_version text not null
        constraint vpatch_state_held_version_check check (char_length(held_version) <= 64),
    held_patches integer not null
        constraint vpatch_state_held_patches_check check (held_patches >= 0),
    seen_at timestamp with time zone not null
);
grant select (singleton, enabled, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, rules, held_at, held_version, held_patches, seen_at),
      insert (enabled, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, rules, held_at, held_version, held_patches, seen_at),
      update (enabled, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, rules, held_at, held_version, held_patches, seen_at)
   on public.vpatch_state to app_poller;
grant select (enabled, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, rules, held_at, held_version, held_patches, seen_at)
   on public.vpatch_state to app_web;

create table public.vpatch_rule (
    name text primary key
        constraint vpatch_rule_name_check check (name ~ '^vpatch-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$'),
    label text not null
        constraint vpatch_rule_label_check check (char_length(label) <= 200),
    description text not null
        constraint vpatch_rule_description_check check (char_length(description) <= 500),
    cves text[] not null
        constraint vpatch_rule_cves_check check (cardinality(cves) <= 64),
    changed_at timestamp with time zone
);
grant select (name, label, description, cves, changed_at), insert (name, label, description, cves, changed_at), delete
   on public.vpatch_rule to app_poller;
grant select (name, label, description, cves, changed_at) on public.vpatch_rule to app_web;
"""

MATCHES = """
alter table waf_match add column patch text not null default '';
grant insert(patch) on table waf_match to app_collector;
alter table waf_match drop constraint waf_match_rule_id_range;
alter table waf_match add constraint waf_match_rule_id_range check (
    (patch = '' and rule_id between 1 and 999999)
    or (rule_id = 0 and patch ~ '^vpatch-[A-Za-z0-9][A-Za-z0-9._-]{0,119}$')) not valid;

alter table waf_finding_path add column patch text not null default '';
alter table waf_finding_path drop constraint waf_finding_path_pkey;
alter table waf_finding_path add constraint waf_finding_path_pkey
    primary key (cluster, object, rule_id, field, hour, path, observed, patch);
grant select(patch) on table waf_finding_path to app_web;

alter table waf_finding_client add column patch text not null default '';
alter table waf_finding_client drop constraint waf_finding_client_pkey;
alter table waf_finding_client add constraint waf_finding_client_pkey
    primary key (cluster, object, rule_id, field, hour, client, path, observed, patch);
grant select(patch) on table waf_finding_client to app_web;
"""

TRIGGER_FUNCTION = """
create or replace function public.waf_finding_add() returns trigger
    language plpgsql security definer
    set search_path to 'pg_catalog', 'public'
    as $$ begin
    insert into waf_finding_path as kept
           (cluster, object, rule_id, field, hour, path, observed, patch,
            requests, last_seen, matched)
    select cluster, object, rule_id, field, date_trunc('hour', occurred_at, 'UTC'), path, observed,
           patch, count(distinct request_id), max(occurred_at),
           (array_agg(matched order by occurred_at desc))[1]
      from added
     group by 1, 2, 3, 4, 5, 6, 7, 8
    on conflict (cluster, object, rule_id, field, hour, path, observed, patch) do update
       set requests = kept.requests + excluded.requests,
           matched = case when excluded.last_seen >= kept.last_seen
                          then excluded.matched else kept.matched end,
           last_seen = greatest(kept.last_seen, excluded.last_seen);

    insert into waf_finding_client
           (cluster, object, rule_id, field, hour, client, path, observed, patch)
    select distinct cluster, object, rule_id, field,
           date_trunc('hour', occurred_at, 'UTC'), client,
           case when rule_id between 1 and 899999 then path else '' end, observed, patch
      from added
    on conflict do nothing;
 return null; end; $$;

revoke all on function public.waf_finding_add() from public;
"""


def upgrade() -> None:
    op.execute(SWITCH)
    op.execute(OPERATIONS)
    op.execute(STATE)
    op.execute(MATCHES)
    op.execute(TRIGGER_FUNCTION)
