"""threat_actors.cleared_at: when an admin last unblocked the IP.

Events up to that moment no longer count towards a threshold, so an unblocked visitor is
not blocked again by the hits they were unblocked for.

Revision ID: 0035
Revises: 0034
"""

import sqlalchemy as sa
from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None

TABLE = "threat_actors"
COLUMN = "cleared_at"


# Idempotent: migration 0001 builds a fresh database from the live models with
# create_all(), so there this column already exists when this runs.
def _has_column() -> bool:
    inspector = sa.inspect(op.get_bind())
    return inspector.has_table(TABLE) and COLUMN in {c["name"] for c in inspector.get_columns(TABLE)}


def upgrade() -> None:
    if not _has_column():
        op.add_column(TABLE, sa.Column(COLUMN, sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    if _has_column():
        op.drop_column(TABLE, COLUMN)
