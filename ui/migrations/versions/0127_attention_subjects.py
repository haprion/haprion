"""Needs attention keeps the evidence of a blocklist, a BMC install and a path list per subject.

`job_attention_evidence` names the jobs *Needs attention* reads - the newest
finished one per cluster, step and subject - and the pruning keeps them. Its
twin in Python, `jobs.SUBJECT_FIELDS`, gained `blocklist_apply`,
`bmc_install` and `path_list_apply` with their operations (0119, 0125,
0126); the function did not, so it kept only the newest of each per cluster.
A failed install on one BMC, followed by a good one on another, lost the
failure's row to the pruning while the page still keyed it on its BMC
(review 26-11-30, ÄR05). The function now names their subjects as the page
does; `tests/test_attention.py` holds the two lists to one.

`cert_issue` stays keyed on the domain as typed, finer than the page's key
(the certificate ID since 26-11-30): every row the page reads is kept.

Revision ID: 0127
Revises: 0126
"""

from __future__ import annotations

from alembic import op

revision = "0127"
down_revision = "0126"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it only keeps more job rows from the pruning; 1.3.5 reads them as it reads any other"
)

FUNCTION = r"""
CREATE OR REPLACE FUNCTION public.job_attention_evidence() RETURNS SETOF bigint
    LANGUAGE sql STABLE
    AS $$
        with ran as (
            select id, cluster, operation, state, created_at,
                   --
                   -- `ending_step`: the deploy a Publish & deploy or a node
                   -- change ran after its own step, when its answer is there.
                   --
                   case
                       when operation in ('changes_publish', 'cluster_node')
                        and payload->'deploy' = 'true'::jsonb
                        and jsonb_typeof(
                                result->(case operation
                                             when 'changes_publish' then 'publish'
                                             else 'node' end)) = 'object'
                       then case
                                when jsonb_typeof(result->'step') = 'string'
                                 and result->>'step' in ('deploy', 'cert_deploy')
                                then result->>'step'
                                when jsonb_typeof(result->'operation') = 'string'
                                 and result->>'operation' = 'cert_deploy'
                                then 'cert_deploy'
                                else 'deploy'
                            end
                       else operation
                   end as ending,
                   --
                   -- `SUBJECT_FIELDS`: what the operation acted on inside its
                   -- cluster; any other operation is about the cluster itself.
                   --
                   case operation
                       when 'cert_issue' then payload->'domain'
                       when 'cert_scep' then payload->'id'
                       when 'cert_import' then payload->'id'
                       when 'cert_request' then payload->'id'
                       when 'cert_receiver' then payload->'receiver'
                       when 'cert_publish' then payload->'certificates'
                       when 'cert_target' then payload->'certificates'
                       when 'cert_delete' then payload->'certificates'
                       when 'server_state' then payload->'object'
                       when 'dynamic_unblock' then payload->'object'
                       when 'dns_profile_apply' then payload->'profile'
                       when 'ndes_profile_apply' then payload->'profile'
                       when 'blocklist_apply' then payload->'name'
                       when 'bmc_install' then payload->'id'
                       when 'path_list_apply' then payload->'name'
                   end as named
              from job
             where state not in ('pending', 'running')
               --
               -- `coalesce`: a refusal with no error in its result is a run,
               -- and `not` over the null the test gives it would drop it.
               --
               and not coalesce(state = 'blocked'
                                and jsonb_typeof(result->'error'->'code') = 'string'
                                and result->'error'->>'code' = 'held_discarded', false)
        ),
        --
        -- A list of strings, or null for anything else. Taken apart first:
        -- SQL does not promise to test `jsonb_typeof` before an array
        -- function is called on a scalar.
        --
        listed as (
            select ran.*,
                   case when jsonb_typeof(named) = 'array' then named end as list
              from ran
        ),
        lists as (
            select listed.*,
                   coalesce(jsonb_array_length(list) > 0
                            and not exists (select 1 from jsonb_array_elements(list) as element
                                             where jsonb_typeof(element) <> 'string'),
                            false) as of_strings
              from listed
        ),
        --
        -- `subjects`: a string is one subject, a list of strings one per
        -- certificate in it, anything else the cluster itself ('').
        --
        subjects as (
            select id, cluster, operation, ending, created_at, named #>> '{}' as subject
              from lists
             where jsonb_typeof(named) = 'string'
            union all
            select lists.id, lists.cluster, lists.operation, lists.ending, lists.created_at, item
              from lists, jsonb_array_elements_text(lists.list) as item
             where lists.of_strings
            union all
            select id, cluster, operation, ending, created_at, ''
              from lists
             where jsonb_typeof(named) is distinct from 'string' and not of_strings
        ),
        steps as (
            select id, cluster, operation as step, subject, created_at from subjects
            union all
            select id, cluster, ending, subject, created_at from subjects
             where ending <> operation
        )
        select distinct on (cluster, step, subject) id
          from steps
         order by cluster, step, subject, created_at desc, id desc
    $$;
"""

PREVIOUS = r"""
CREATE OR REPLACE FUNCTION public.job_attention_evidence() RETURNS SETOF bigint
    LANGUAGE sql STABLE
    AS $$
        with ran as (
            select id, cluster, operation, state, created_at,
                   --
                   -- `ending_step`: the deploy a Publish & deploy or a node
                   -- change ran after its own step, when its answer is there.
                   --
                   case
                       when operation in ('changes_publish', 'cluster_node')
                        and payload->'deploy' = 'true'::jsonb
                        and jsonb_typeof(
                                result->(case operation
                                             when 'changes_publish' then 'publish'
                                             else 'node' end)) = 'object'
                       then case
                                when jsonb_typeof(result->'step') = 'string'
                                 and result->>'step' in ('deploy', 'cert_deploy')
                                then result->>'step'
                                when jsonb_typeof(result->'operation') = 'string'
                                 and result->>'operation' = 'cert_deploy'
                                then 'cert_deploy'
                                else 'deploy'
                            end
                       else operation
                   end as ending,
                   --
                   -- `SUBJECT_FIELDS`: what the operation acted on inside its
                   -- cluster; any other operation is about the cluster itself.
                   --
                   case operation
                       when 'cert_issue' then payload->'domain'
                       when 'cert_scep' then payload->'id'
                       when 'cert_import' then payload->'id'
                       when 'cert_request' then payload->'id'
                       when 'cert_receiver' then payload->'receiver'
                       when 'cert_publish' then payload->'certificates'
                       when 'cert_target' then payload->'certificates'
                       when 'cert_delete' then payload->'certificates'
                       when 'server_state' then payload->'object'
                       when 'dynamic_unblock' then payload->'object'
                       when 'dns_profile_apply' then payload->'profile'
                       when 'ndes_profile_apply' then payload->'profile'
                   end as named
              from job
             where state not in ('pending', 'running')
               --
               -- `coalesce`: a refusal with no error in its result is a run,
               -- and `not` over the null the test gives it would drop it.
               --
               and not coalesce(state = 'blocked'
                                and jsonb_typeof(result->'error'->'code') = 'string'
                                and result->'error'->>'code' = 'held_discarded', false)
        ),
        --
        -- A list of strings, or null for anything else. Taken apart first:
        -- SQL does not promise to test `jsonb_typeof` before an array
        -- function is called on a scalar.
        --
        listed as (
            select ran.*,
                   case when jsonb_typeof(named) = 'array' then named end as list
              from ran
        ),
        lists as (
            select listed.*,
                   coalesce(jsonb_array_length(list) > 0
                            and not exists (select 1 from jsonb_array_elements(list) as element
                                             where jsonb_typeof(element) <> 'string'),
                            false) as of_strings
              from listed
        ),
        --
        -- `subjects`: a string is one subject, a list of strings one per
        -- certificate in it, anything else the cluster itself ('').
        --
        subjects as (
            select id, cluster, operation, ending, created_at, named #>> '{}' as subject
              from lists
             where jsonb_typeof(named) = 'string'
            union all
            select lists.id, lists.cluster, lists.operation, lists.ending, lists.created_at, item
              from lists, jsonb_array_elements_text(lists.list) as item
             where lists.of_strings
            union all
            select id, cluster, operation, ending, created_at, ''
              from lists
             where jsonb_typeof(named) is distinct from 'string' and not of_strings
        ),
        steps as (
            select id, cluster, operation as step, subject, created_at from subjects
            union all
            select id, cluster, ending, subject, created_at from subjects
             where ending <> operation
        )
        select distinct on (cluster, step, subject) id
          from steps
         order by cluster, step, subject, created_at desc, id desc
    $$;
"""


def upgrade() -> None:
    op.execute(FUNCTION)


def downgrade() -> None:
    op.execute(PREVIOUS)
