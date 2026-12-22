"""Validate the check on a match's rule and patch, which 0139 added `not valid`.

Validating reads every row of `waf_match`, so it is done after the
migrations' transaction has committed (`autocommit_block`), where it takes a
lock that lets the collector write and the web read. Run again it does nothing.

Revision ID: 0140
Revises: 0139
"""

from __future__ import annotations

from alembic import op

revision = "0140"
down_revision = "0139"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = "it validates a check 0139 added, which 1.4.0 writes within"


def upgrade() -> None:
    with op.get_context().autocommit_block():
        op.execute("alter table waf_match validate constraint waf_match_rule_id_range")
