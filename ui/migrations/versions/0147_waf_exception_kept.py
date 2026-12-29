"""What each WAF exception let through, kept for as long as the exception is there.

The counts the WAF page read are kept per hour and go with the traffic log's
days, so an exception nothing had used for a week read as one nobody ever used.
Which exceptions are still needed is the question the page is opened for, so
what they let through is kept apart, without a time limit.

`waf_exception` is one row an exception the poller has seen published: the
object, the rule, when it was made, and `scope`, a digest of what it names
(`db.waf.CounterScope.kept_as`). A renamed object's row follows it, and `names`
says what the object was called before, since the nodes log the old name until
the rename is deployed; a name another object takes is no longer among them.
`waf_exception_day` is its requests per UTC day, name they were logged under and
counter that counted them, which are apart and add up. A day is written over with the larger of what is
held and what the hours say now, so it can be written any number of times, and
a day whose hours are half gone keeps its figure. `waf_exception_client` is a
digest of each client's address, to count them by. It is no secret: whoever
tries every address finds the ones behind it.

`waf_exception_start` says from when the counts are whole: the oldest hour
there is as this runs. What an exception made before that let through earlier
is not known, which is another thing than nothing.

The poller writes the rows, since it holds the published objects that say what
an exception covers, and reads the hourly counts for it. The web adds what the
hours hold that the poller has not taken yet.

Revision ID: 0147
Revises: 0146
"""

from __future__ import annotations

from alembic import op

revision = "0147"
down_revision = "0146"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = "it adds four tables and read grants; 1.5.3 neither reads nor writes them"

TABLES = """
create table public.waf_exception (
    id bigint generated always as identity,
    cluster text not null,
    object text not null,
    rule_id integer not null,
    scope bytea not null,
    made_at timestamp with time zone,
    names text[] not null default '{}',
    constraint waf_exception_pkey primary key (id),
    constraint waf_exception_once unique (cluster, object, scope),
    constraint waf_exception_cluster_shape check (cluster ~ '^[a-z][a-z0-9-]{0,62}$'),
    constraint waf_exception_object_shape check (object ~ '^[a-z][a-z0-9_-]{0,39}$'),
    constraint waf_exception_scope_shape check (octet_length(scope) = 32)
);

create table public.waf_exception_day (
    exception_id bigint not null,
    object text not null,
    counter integer not null,
    day date not null,
    requests bigint not null,
    last_seen timestamp with time zone not null,
    constraint waf_exception_day_pkey primary key (exception_id, object, counter, day),
    constraint waf_exception_day_of foreign key (exception_id)
        references public.waf_exception (id) on delete cascade
);

create table public.waf_exception_client (
    exception_id bigint not null,
    client bytea not null,
    constraint waf_exception_client_pkey primary key (exception_id, client),
    constraint waf_exception_client_shape check (octet_length(client) = 16),
    constraint waf_exception_client_of foreign key (exception_id)
        references public.waf_exception (id) on delete cascade
);

create table public.waf_exception_start (
    only_row boolean not null default true,
    at timestamp with time zone not null,
    constraint waf_exception_start_pkey primary key (only_row),
    constraint waf_exception_start_one check (only_row)
);
insert into public.waf_exception_start (at)
select coalesce(min(hour), statement_timestamp()) from public.waf_finding_path;

grant select (id, cluster, object, rule_id, scope, made_at, names),
      insert (cluster, object, rule_id, scope, made_at),
      update (object, names)
    on table public.waf_exception to app_poller;
grant select (exception_id, object, counter, day, requests, last_seen),
      insert (exception_id, object, counter, day, requests, last_seen),
      update (requests, last_seen)
    on table public.waf_exception_day to app_poller;
grant select (exception_id, client), insert (exception_id, client)
    on table public.waf_exception_client to app_poller;

grant select (id, cluster, object, scope, names) on table public.waf_exception to app_web;
grant select (exception_id, object, counter, day, requests, last_seen)
    on table public.waf_exception_day to app_web;
grant select (at) on table public.waf_exception_start to app_web;
grant select (exception_id, client) on table public.waf_exception_client to app_web;

grant select (cluster, object, rule_id, field, hour, path, requests, last_seen)
    on table public.waf_finding_path to app_poller;
grant select (cluster, object, rule_id, field, hour, client, path)
    on table public.waf_finding_client to app_poller;
"""


def upgrade() -> None:
    op.execute(TABLES)
