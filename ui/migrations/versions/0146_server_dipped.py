"""A server that went down and came back between two status readings gets an event.

The poller compares states, so an outage shorter than the time between two
readings left no row under *Events → Nodes*. HAProxy counts a server's
transitions to DOWN (`chkdown`), and the nodes now report the count: the poller
keeps the last one it read per server (`node_event_state`, kind `downs`) and
writes `server_dipped` for the transitions no other event tells of.

Revision ID: 0146
Revises: 0145
"""

from __future__ import annotations

from alembic import op

revision = "0146"
down_revision = "0145"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = (
    "it only lets two checks take one more value each; 1.5.1 writes neither, passes over a kept "
    "count it does not know, and shows such an event by its name"
)

CHECKS = """
alter table public.node_event drop constraint node_event_event_check;
alter table public.node_event add constraint node_event_event_check check (event in (
    'server_down', 'server_up', 'server_dipped', 'vip_moved', 'node_silent', 'node_back'));
alter table public.node_event_state drop constraint node_event_state_kind_check;
alter table public.node_event_state add constraint node_event_state_kind_check check (kind in (
    'server', 'downs', 'vip', 'node'));
"""


def upgrade() -> None:
    op.execute(CHECKS)
