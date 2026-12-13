"""The index on `traffic_log.server_address` for the days that exist (review 26-12-13, GB-01).

0133 added the column and made the partition function build its trigram index
for each day made from then on. This builds it for the days already there, one
at a time and `concurrently`, which lets the web read and the collector write
while it is built. On a day from before every row is empty, so it reads the day
once and stores nothing (18 ms for 400 000 rows, PostgreSQL 18, 26-12-12).

Nothing runs before the block, so what the block does is all there is to
repeat: the migration can be run again after a stop anywhere in it
(`test_migration_locks`). A build that stopped leaves an
invalid index; it is dropped and made again. A day that went in the meantime
(the retention, the hourly budget) is passed over.

Revision ID: 0135
Revises: 0134
"""

from __future__ import annotations

from alembic import op
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

revision = "0135"
down_revision = "0134"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it adds an index per day and nothing else; 1.3.8 neither reads nor writes the column "
    "it covers, and the partition function it replaces made every other index"
)

UNDEFINED_TABLE = "42P01"


def upgrade() -> None:
    with op.get_context().autocommit_block():
        connection = op.get_bind()
        days = connection.execute(
            text(
                "select c.relname from pg_inherits i join pg_class c on c.oid = i.inhrelid"
                " where i.inhparent = 'traffic_log'::regclass order by c.relname"
            )
        ).scalars()
        for day in list(days):
            index = f"{day}_server_address"
            try:
                invalid = connection.execute(
                    text(
                        "select not i.indisvalid from pg_index i"
                        " join pg_class c on c.oid = i.indexrelid where c.relname = :index"
                    ),
                    {"index": index},
                ).scalar()
                if invalid:
                    connection.execute(text(f'drop index concurrently if exists "{index}"'))
                connection.execute(
                    text(
                        f'create index concurrently if not exists "{index}" on "{day}"'
                        " using gin (server_address gin_trgm_ops) where server_address is not null"
                    )
                )
            except ProgrammingError as error:
                # The day was dropped after it was listed.
                if getattr(error.orig, "sqlstate", None) != UNDEFINED_TABLE:
                    raise
