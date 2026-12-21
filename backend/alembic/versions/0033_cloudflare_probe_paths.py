"""Cloudflare firewalls block scanner probe paths, and learn from those blocks.

firewall_connectors gains:
- probe_block: the "Ghostwire Block" rule also blocks the probe paths
  (app.core.probe_paths). On for every connector, existing ones included: the built-in
  list is paths no public site serves, and a Cloudflare firewall's rule takes them on its
  next update. Other connector types ignore it.
- probe_paths: an admin's extra paths, one per line.
- learn_edge_blocks: read Cloudflare's blocks of those paths back as threat events, so a
  scanner stopped at the edge is still scored and banned. On by default; needs the token
  to have Zone Analytics Read, and says so in the connector's test until it does.
- edge_events_since: how far the import has read.

Revision ID: 0033
Revises: 0032
"""

import sqlalchemy as sa
from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

TABLE = "firewall_connectors"


# Idempotent: migration 0001 builds a fresh database from the live models with
# create_all(), so there these columns already exist when this runs.
def _has_column(column: str) -> bool:
    inspector = sa.inspect(op.get_bind())
    return inspector.has_table(TABLE) and column in {c["name"] for c in inspector.get_columns(TABLE)}


def upgrade() -> None:
    for column in ("probe_block", "learn_edge_blocks"):
        if not _has_column(column):
            op.add_column(TABLE, sa.Column(column, sa.Boolean(), nullable=False, server_default=sa.true()))
            op.alter_column(TABLE, column, existing_type=sa.Boolean(), existing_nullable=False, server_default=None)
    if not _has_column("probe_paths"):
        op.add_column(TABLE, sa.Column("probe_paths", sa.Text(), nullable=True))
    if not _has_column("edge_events_since"):
        op.add_column(TABLE, sa.Column("edge_events_since", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    for column in ("edge_events_since", "probe_paths", "learn_edge_blocks", "probe_block"):
        if _has_column(column):
            op.drop_column(TABLE, column)
