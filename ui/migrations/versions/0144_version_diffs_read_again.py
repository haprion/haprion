"""Every version's diff read once more, now that it carries the proxies' documents.

*Changes* names the settings a version changed, out of the documents as they
were and as they became, and the diffs kept until now hold only the lines. The
table is a copy of what the cluster's repository says: emptied, the poller
fills it again, ten versions a pass and the newest first. Until then a version
says that it is not fetched yet, as a new one does.

Revision ID: 0144
Revises: 0143
"""

from __future__ import annotations

from alembic import op

revision = "0144"
down_revision = "0143"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = "1.4.2 fetches a diff that is not kept, and ignores what it does not know"


def upgrade() -> None:
    op.execute("delete from public.version_diff")
