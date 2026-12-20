"""Banned networks (ASNs).

- network_bans: one row per banned autonomous system (app/models/network_ban.py).
- firewall_connectors.asn_synced: the ASN list a Cloudflare firewall last took, so the
  firewall-push task only rewrites its rule when the list has changed.

Both are new and empty, so nothing is copied or rewritten. Idempotent: migration 0001
builds a fresh database from the live models, which already have them.

Revision ID: 0028
Revises: 0027
"""

import sqlalchemy as sa
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    if not inspector.has_table("network_bans"):
        op.create_table(
            "network_bans",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("asn", sa.BigInteger(), nullable=False),
            sa.Column("name", sa.String(255), nullable=True),
            sa.Column("reason", sa.Text(), nullable=True),
            sa.Column("created_by", sa.String(36), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_network_bans_asn", "network_bans", ["asn"], unique=True)
    columns = {c["name"] for c in inspector.get_columns("firewall_connectors")}
    if "asn_synced" not in columns:
        op.add_column("firewall_connectors", sa.Column("asn_synced", sa.Text(), nullable=True))


def downgrade() -> None:
    inspector = sa.inspect(op.get_bind())
    columns = {c["name"] for c in inspector.get_columns("firewall_connectors")}
    if "asn_synced" in columns:
        op.drop_column("firewall_connectors", "asn_synced")
    if inspector.has_table("network_bans"):
        op.drop_table("network_bans")
