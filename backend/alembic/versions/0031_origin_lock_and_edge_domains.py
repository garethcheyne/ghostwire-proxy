"""Origin lock for proxy hosts, and per-domain edge defaults.

proxy_hosts gains origin_lock (refuse connections that don't come from the host's
CDN edge, off by default so nothing changes on upgrade) and origin_lock_allow_lan
(keep the local network able to connect directly, on by default). edge_domains
holds the defaults new hosts under a domain start with.

Revision ID: 0031
Revises: 0030
"""

import sqlalchemy as sa
from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


# Idempotent: migration 0001 builds a fresh database from the live models with
# create_all(), so there this schema already exists when this runs.
def _has_table(table: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table)


def _has_column(table: str, column: str) -> bool:
    if not _has_table(table):
        return False
    return column in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def upgrade() -> None:
    for column, default in (("origin_lock", sa.false()), ("origin_lock_allow_lan", sa.true())):
        if not _has_column("proxy_hosts", column):
            op.add_column("proxy_hosts", sa.Column(column, sa.Boolean(), nullable=False, server_default=default))
            op.alter_column("proxy_hosts", column, existing_type=sa.Boolean(), existing_nullable=False, server_default=None)

    if not _has_table("edge_domains"):
        op.create_table(
            "edge_domains",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("domain", sa.String(length=255), nullable=False),
            sa.Column("cdn_provider", sa.String(length=20), nullable=False),
            sa.Column("origin_lock", sa.Boolean(), nullable=False),
            sa.Column("origin_lock_allow_lan", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_edge_domains_domain", "edge_domains", ["domain"], unique=True)


def downgrade() -> None:
    if _has_table("edge_domains"):
        op.drop_index("ix_edge_domains_domain", table_name="edge_domains")
        op.drop_table("edge_domains")
    for column in ("origin_lock_allow_lan", "origin_lock"):
        if _has_column("proxy_hosts", column):
            op.drop_column("proxy_hosts", column)
