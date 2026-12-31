"""What each node last said it runs, and the proxies of the versions they run.

`cluster_status` is one row a cluster, written over by every reading, so a node
that stops answering takes with it what it ran and that it held the VIP. The
question a page asks then - what are visitors served right now - has no answer
better than the last one the node gave, with the time it gave it.

`node_last_status` is that answer: one row a node, touched only by a reading
the node answered with a usable status. `holds_vip` is null when it answered
without being able to say; `held_vip_at` is when it was last the only node that
held the VIP, and the newest of a cluster's is its last confirmed owner.
`held_version` and `held_commit` are what it ran then: a node may be given
another version after it lost the VIP, which visitors were never served.

`version_objects` is the proxies of every version a node runs or last ran, as
The objects cache is the newest version's. A node left behind serves its own
version, and showing the newest in its place would be wrong with no sign of
it: where a version cannot be read, `error` says why. A listing once read is
kept when a later reading of it fails, since a version never changes. `basis`
is the engine's word for what the listing depends on beside its commit.

The poller writes both and removes the rows of nodes and versions no longer
there; the web reads them.

Revision ID: 0148
Revises: 0147
"""

from __future__ import annotations

from alembic import op

revision = "0148"
down_revision = "0147"
branch_labels = None
depends_on = None

ROLLBACK_SAFE = True
ROLLBACK_SAFE_BECAUSE = "it adds two tables; 1.5.3 neither reads nor writes them"

TABLES = """
create table public.node_last_status (
    cluster text not null,
    node text not null,
    version integer,
    commit text,
    holds_vip boolean,
    answered_at timestamp with time zone not null,
    held_vip_at timestamp with time zone,
    held_version integer,
    held_commit text,
    constraint node_last_status_pkey primary key (cluster, node),
    constraint node_last_status_cluster_shape check (cluster ~ '^[a-z][a-z0-9-]{0,62}$'),
    constraint node_last_status_commit_shape check (commit ~ '^[0-9a-f]{40,64}$'),
    constraint node_last_status_release check ((version is null) = (commit is null)),
    constraint node_last_status_held_commit_shape check (held_commit ~ '^[0-9a-f]{40,64}$'),
    constraint node_last_status_held_release check (
        (held_version is null) = (held_commit is null)
        and (held_commit is null or held_vip_at is not null))
);

create table public.version_objects (
    cluster text not null,
    commit text not null,
    basis text not null default '',
    result jsonb,
    error text,
    read_at timestamp with time zone not null,
    constraint version_objects_pkey primary key (cluster, commit),
    constraint version_objects_cluster_shape check (cluster ~ '^[a-z][a-z0-9-]{0,62}$'),
    constraint version_objects_commit_shape check (commit ~ '^[0-9a-f]{40,64}$'),
    constraint version_objects_says_something check (num_nonnulls(result, error) > 0),
    constraint version_objects_error_length check (char_length(error) <= 2000)
);

grant select (cluster, node, version, commit, holds_vip, answered_at, held_vip_at,
        held_version, held_commit),
      insert (cluster, node, version, commit, holds_vip, answered_at, held_vip_at,
        held_version, held_commit),
      update (version, commit, holds_vip, answered_at, held_vip_at,
        held_version, held_commit)
    on table public.node_last_status to app_poller;
grant delete on table public.node_last_status to app_poller;
grant select (cluster, commit, basis, result, error, read_at),
      insert (cluster, commit, basis, result, error, read_at),
      update (basis, result, error, read_at)
    on table public.version_objects to app_poller;
grant delete on table public.version_objects to app_poller;

grant select (cluster, node, version, commit, holds_vip, answered_at, held_vip_at,
        held_version, held_commit)
    on table public.node_last_status to app_web;
grant select (cluster, commit, basis, result, error, read_at)
    on table public.version_objects to app_web;
"""


def upgrade() -> None:
    op.execute(TABLES)
