"""Agent auto-ban: when an agent was confirmed and when it was banned.

`confirmed_at` starts the observation window auto-ban waits out before banning, so the
deception layer finishes its capture first; `banned_at` records the ban for the AI
Agents page. The new auto-ban settings need no rows: unset `agentdef_*` keys read as
their defaults (auto-ban off).

Also indexes `agent_honeytokens.served_at`, which the proxy's watch list is now ordered by.

Idempotent like 0023, so a database that already has the columns is left alone.

Revision ID: 0024
Revises: 0023
"""

import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def _has_column(table: str, column: str) -> bool:
    return column in {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _has_index(table: str, name: str) -> bool:
    return name in {i["name"] for i in sa.inspect(op.get_bind()).get_indexes(table)}


def upgrade() -> None:
    if not _has_column("agent_detections", "confirmed_at"):
        op.add_column("agent_detections", sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True))
    if not _has_column("agent_detections", "banned_at"):
        op.add_column("agent_detections", sa.Column("banned_at", sa.DateTime(timezone=True), nullable=True))
    if not _has_index("agent_honeytokens", "ix_agent_honeytokens_served_at"):
        op.create_index("ix_agent_honeytokens_served_at", "agent_honeytokens", ["served_at"])


def downgrade() -> None:
    if _has_index("agent_honeytokens", "ix_agent_honeytokens_served_at"):
        op.drop_index("ix_agent_honeytokens_served_at", table_name="agent_honeytokens")
    if _has_column("agent_detections", "banned_at"):
        op.drop_column("agent_detections", "banned_at")
    if _has_column("agent_detections", "confirmed_at"):
        op.drop_column("agent_detections", "confirmed_at")
