"""How a path list matches, both the saved row and the poller's reading.

Revision ID: 0137
Revises: 0136
"""

from alembic import op

revision = "0137"
down_revision = "0136"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "older writers omit both columns, which accept the prefix default and null respectively"
)


def upgrade() -> None:
    op.execute(
        "alter table public.path_list add column match text not null default 'prefix' "
        "constraint path_list_match_check check (match in ('prefix', 'contains'))"
    )
    op.execute(
        "alter table public.list_file add column match text "
        "constraint list_file_match_check check (match in ('prefix', 'contains'))"
    )
    op.execute(
        "update public.list_file set match = 'prefix' where kind = 'path_list' and revision > 0"
    )
    op.execute(
        "grant select (match), insert (match), update (match) on public.path_list to app_web"
    )
    op.execute("grant select (match) on public.path_list to app_worker")
    op.execute(
        "grant select (match), insert (match), update (match) on public.list_file to app_poller"
    )
    op.execute("grant select (match) on public.list_file to app_web")
