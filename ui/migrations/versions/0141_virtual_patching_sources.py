"""Virtual patching from more than one source: what came of each (B633).

`vpatch_source_state` has a row for each source root's file has: its settings,
what the refresh timer last did with it, and how many of its patches no other
source has. The poller writes the rows whole from the manager's reading, and
the web reads them.

`vpatch_state` is of the rules in force. `failed_at` and `error` there are of
the sources together, when they could not be put together; when one source did
not answer is in its own row. What 0139 kept there of the one source it knew
is moved to that source's row, so the page has it before the first reading.

Revision ID: 0141
Revises: 0140
"""

from __future__ import annotations

from alembic import op

revision = "0141"
down_revision = "0140"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds a table 1.4.1 does not read and empties columns of `vpatch_state` that 1.4.1's "
    "poller writes again with its first reading"
)

SOURCES = """
create table public.vpatch_source_state (
    source text primary key
        constraint vpatch_source_state_source_check check (source ~ '^[a-z][a-z0-9_-]{0,31}$'),
    url text not null
        constraint vpatch_source_state_url_check
            check (url like 'https://%' and char_length(url) <= 2048),
    every_hours integer not null
        constraint vpatch_source_state_every_hours_check
            check (every_hours in (1, 2, 4, 8, 12, 24)),
    attempted_at timestamp with time zone,
    fetched_at timestamp with time zone,
    failed_at timestamp with time zone,
    failure text not null
        constraint vpatch_source_state_failure_check check (failure in ('', 'source', 'rules')),
    error text not null
        constraint vpatch_source_state_error_check check (char_length(error) <= 500),
    version text not null
        constraint vpatch_source_state_version_check check (char_length(version) <= 64),
    taken_at timestamp with time zone,
    patches integer not null
        constraint vpatch_source_state_patches_check check (patches >= 0),
    alone integer not null
        constraint vpatch_source_state_alone_check check (alone between 0 and patches),
    held_at timestamp with time zone,
    held_version text not null
        constraint vpatch_source_state_held_version_check check (char_length(held_version) <= 64),
    held_patches integer not null
        constraint vpatch_source_state_held_patches_check check (held_patches >= 0)
);
grant select (source, url, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, alone, held_at, held_version, held_patches),
      insert (source, url, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, alone, held_at, held_version, held_patches),
      delete
   on public.vpatch_source_state to app_poller;
grant select (source, url, every_hours, attempted_at, fetched_at, failed_at, failure, error,
              version, taken_at, patches, alone, held_at, held_version, held_patches)
   on public.vpatch_source_state to app_web;
"""

MOVE = """
insert into public.vpatch_source_state
       (source, url, every_hours, attempted_at, fetched_at, failed_at, failure, error,
        version, taken_at, patches, alone, held_at, held_version, held_patches)
select 'cves', 'https://cdn-hub.crowdsec.net/crowdsecurity/master/', every_hours, attempted_at,
       fetched_at, failed_at, failure, error, version, taken_at, patches, patches, held_at,
       held_version, held_patches
  from public.vpatch_state;
update public.vpatch_state
   set attempted_at = null, fetched_at = null, failed_at = null, failure = '', error = '',
       held_at = null, held_version = '', held_patches = 0;
"""


def upgrade() -> None:
    op.execute(SOURCES)
    op.execute(MOVE)
