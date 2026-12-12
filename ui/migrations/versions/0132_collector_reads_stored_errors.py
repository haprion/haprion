"""The collector may ask which connection errors are stored already (review 26-12-12, D1).

The count a minute is held to (`connection_error_minute`) was raised for every
row of a batch before the duplicate trigger turned away the ones stored
already. A batch read again - the collector stopped between the commit and
moving its place in the file - filled the minute with repeats, and the unique
errors after them were counted as not kept. The collector now asks which of
the batch's rows are there before it counts, by the table's key, and needs to
read those two columns for it, and nothing else of the table.

Revision ID: 0132
Revises: 0131
"""

from __future__ import annotations

from alembic import op

revision = "0132"
down_revision = "0131"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it grants the collector `select` on two columns of `connection_error`; 1.3.8's "
    "collector does not use it"
)


def upgrade() -> None:
    op.execute("grant select (occurred_at, event_id) on table connection_error to app_collector")
