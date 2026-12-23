"""A revision is used once, whatever row it was of.

A page names the row it showed by its revision, and a save or a removal is
held to it. The revision began again at 1 when a row was removed and made
again under the same name, so a page opened before that passed for one that
had seen the new row: it could throw away a draft somebody had just started.

Two sequences instead. `draft_revision` numbers every write of a draft, a
saved change and a cluster's saved document, from the trigger that raised the
revision before. `definition_revision` numbers every save of a blocklist, a
path list and a certificate profile, whose files carry the number and stop at
1 000 000; it starts above every number a row or a finished job names, and
stops below 900 000.

`next_definition_revision` also passes the row's own number: a path list is
taken in from its file at the file's revision, and 1.4.1 adds one by itself.
A number from there up is one somebody wrote in a file. It counts on by
itself and moves nothing, and is never drawn for another: the sequence is every list's and profile's, and one
row near the end would have been the end for all of them.

Revision ID: 0142
Revises: 0141
"""

from __future__ import annotations

from alembic import op

revision = "0142"
down_revision = "0141"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "1.4.1 reads a draft's revision as it is stored and numbers its lists and profiles itself, "
    "from the row's own number"
)

DRAFTS = """
create sequence public.draft_revision as integer;
select setval(
    'public.draft_revision',
    greatest(
        1000,
        (select max(revision) from public.proxy_draft),
        (select max(revision) from public.cluster_change)
    )
);
grant usage on sequence public.draft_revision to app_web;
create or replace function public.proxy_draft_touch() returns trigger
    language plpgsql
    as $$
    begin
        new.revision := nextval('public.draft_revision');
        new.updated_at := statement_timestamp();
        return new;
    end;
    $$;
drop trigger proxy_draft_touch on public.proxy_draft;
create trigger proxy_draft_touch before insert or update on public.proxy_draft
    for each row execute function public.proxy_draft_touch();
drop trigger cluster_change_touch on public.cluster_change;
create trigger cluster_change_touch before insert or update on public.cluster_change
    for each row execute function public.proxy_draft_touch();
"""

DEFINITIONS = """
create sequence public.definition_revision as integer maxvalue 899999;
select setval(
    'public.definition_revision',
    greatest(
        1,
        (select max(revision) from public.blocklist where revision < 899999),
        (select max(revision) from public.path_list where revision < 899999),
        (select max(revision) from public.list_file where revision < 899999),
        (select max(revision) from public.dns_provider_profile where revision < 899999),
        (select max(revision) from public.ndes_provider_profile where revision < 899999),
        (select max((payload ->> 'revision')::integer)
           from public.job
          where operation in ('blocklist_apply', 'path_list_apply', 'dns_profile_apply',
                              'ndes_profile_apply')
            and case jsonb_typeof(payload -> 'revision')
                    when 'number' then (payload ->> 'revision')::numeric < 899999
                    else false
                end)
    )
);
grant usage, update on sequence public.definition_revision to app_web;
create function public.next_definition_revision(after integer) returns integer
    language plpgsql
    as $$
    begin
        if after >= 899999 then
            return after + 1;
        end if;
        perform pg_advisory_xact_lock(hashtext('definition_revision'));
        return setval(
            'public.definition_revision',
            greatest(nextval('public.definition_revision'), after + 1)
        );
    end;
    $$;
revoke all on function public.next_definition_revision(integer) from public;
grant execute on function public.next_definition_revision(integer) to app_web;
"""


def upgrade() -> None:
    op.execute(DRAFTS)
    op.execute(DEFINITIONS)
