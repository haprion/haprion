"""A blocklist version held for growing too far, as the refresh says it (review 26-12-12, A3).

The refresh holds a fetched version that covers more than twice the addresses
of the last good one from the same source, and keeps sending the last good
one; *Accept* on Settings sends it. The poller copies what the refresh's state
says of it - when it was fetched, its entries, and how far it reached - into
`blocklist_state`, beside the rest of the list's state, and the web reads it.

Three columns with defaults on a table of a row per list: nothing to rewrite.

Revision ID: 0134
Revises: 0133
"""

from __future__ import annotations

from alembic import op

revision = "0134"
down_revision = "0133"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds three columns with defaults; 1.3.8's poller and web name the columns they "
    "write and read, and leave these alone"
)


def upgrade() -> None:
    op.execute(
        """
        alter table public.blocklist_state
            add column held_at timestamp with time zone,
            add column held_entries integer not null default 0
                constraint blocklist_state_held_entries_check
                check (held_entries between 0 and 1000000),
            add column held_reach text not null default ''
                constraint blocklist_state_held_reach_check check (char_length(held_reach) <= 500)
        """
    )
    op.execute(
        "grant select (held_at, held_entries, held_reach), "
        "insert (held_at, held_entries, held_reach), "
        "update (held_at, held_entries, held_reach) on public.blocklist_state to app_poller"
    )
    op.execute(
        "grant select (held_at, held_entries, held_reach) on public.blocklist_state to app_web"
    )
