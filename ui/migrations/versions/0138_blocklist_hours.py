"""The hours between a blocklist's fetches: 1, 2, 4, 8, 12 or 24 (B619).

Six hours is not among them; a list that had it is fetched every four. The
command line's own file of the list reads the same (`blocklist_store.EARLIER_HOURS`).
The constraint still takes 6: the form of the interface before this one writes
it, while this runs and after a rollback. Nothing newer does.

Revision ID: 0138
Revises: 0137
"""

from alembic import op

revision = "0138"
down_revision = "0137"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "every number older code writes is still taken; one it does not know, 2, 4 or 8, it shows, "
    "with the list as not applied, and the list is fetched as before"
)


def upgrade() -> None:
    op.execute("alter table public.blocklist drop constraint blocklist_every_hours_check")
    op.execute("update public.blocklist set every_hours = 4 where every_hours = 6")
    op.execute(
        "alter table public.blocklist add constraint blocklist_every_hours_check "
        "check (every_hours in (1, 2, 4, 6, 8, 12, 24))"
    )
