"""0130's wider check on `traffic_log.termination` is validated, outside its transaction (review 26-12-12, D2).

A release's migrations run in one transaction (`env.py`), and a check added
there and validated in the same transaction reads every row of the traffic log
while it holds the lock that keeps the web and the collector out, for as long
as the log is long. So 0130 adds the check `not valid`, which reads nothing,
and this commits that transaction before it validates. Validating takes a lock
that lets reads and writes go on; the rows already there passed the narrower
check 0130 replaced, so the reading finds nothing.

On a database 0130 already validated - before it was written this way - the
constraint is valid, and validating it again does nothing.

Revision ID: 0131
Revises: 0130
"""

from __future__ import annotations

from alembic import op

revision = "0131"
down_revision = "0130"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it validates a check 0130 added; no column, table or grant changes, and 1.3.8 writes "
    "within the check"
)


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("alter table traffic_log validate constraint traffic_log_termination_shape")
