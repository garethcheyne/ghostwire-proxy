"""AI-agent detection and active deception

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-17

Adds the tables behind the agent-detection layer that replaces the passive
honeypot's "log and forget" with "detect an ARTEX-class AI agent, record its
traffic in full, and (optionally) engage it":

  - agent_detections  one rolling profile per client IP (verdict, score, signals)
  - agent_captures    individual captured requests (full headers + body sample)
  - agent_honeytokens fake secrets served in deception responses; replay = confirmation

Detection on/off, active deception and thresholds live in the settings table
(agentdef_* keys), seeded here so the feature is present but off out of the box.
"""
from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


# Idempotent: 0001 builds a fresh database from the live models with create_all(),
# so there these tables already exist when this runs.
def _has_table(table: str) -> bool:
    return sa.inspect(op.get_bind()).has_table(table)


def _has_index(table: str, name: str) -> bool:
    if not _has_table(table):
        return False
    return name in {i["name"] for i in sa.inspect(op.get_bind()).get_indexes(table)}


DEFAULT_SETTINGS = {
    "agentdef_enabled": ("false", "Detect AI-agent (ARTEX-class) traffic and record it"),
    "agentdef_active_deception": (
        "false",
        "Engage confirmed agents (decoy + honeytoken + tarpit) instead of only recording",
    ),
    "agentdef_adversarial_payload": (
        "false",
        "For confirmed agents only: serve a labyrinth of linked decoy pages laced with "
        "prompt-injection tripwires and honeytokens",
    ),
    "agentdef_tarpit_ms": ("1500", "Delay added to a confirmed agent's responses, in ms"),
    "agentdef_suspect_score": ("40", "Score at which a client is flagged as a suspected agent"),
    "agentdef_confirm_score": ("80", "Score at which a client is confirmed an agent"),
}


def upgrade() -> None:
    if not _has_table("agent_detections"):
        op.create_table(
            "agent_detections",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("client_ip", sa.String(length=45), nullable=False),
            sa.Column("verdict", sa.String(length=20), nullable=False, server_default="suspected"),
            sa.Column("score", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("reasons", sa.Text(), nullable=True),
            sa.Column("request_count", sa.Integer(), server_default="0"),
            sa.Column("status_4xx_count", sa.Integer(), server_default="0"),
            sa.Column("distinct_paths", sa.Integer(), server_default="0"),
            sa.Column("ua_families", sa.Text(), nullable=True),
            sa.Column("user_agent", sa.Text(), nullable=True),
            sa.Column("host", sa.String(length=255), nullable=True),
            sa.Column("country_code", sa.String(length=5), nullable=True),
            sa.Column("country_name", sa.String(length=100), nullable=True),
            sa.Column("active_deception_applied", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_agent_detections_client_ip", "agent_detections", ["client_ip"], unique=True)
        op.create_index("ix_agent_detections_verdict", "agent_detections", ["verdict"])
        op.create_index("ix_agent_detections_last_seen", "agent_detections", ["last_seen"])

    if not _has_table("agent_captures"):
        op.create_table(
            "agent_captures",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("client_ip", sa.String(length=45), nullable=False),
            sa.Column("request_method", sa.String(length=10), nullable=True),
            sa.Column("request_uri", sa.Text(), nullable=True),
            sa.Column("query_string", sa.Text(), nullable=True),
            sa.Column("request_headers", sa.Text(), nullable=True),
            sa.Column("request_body", sa.Text(), nullable=True),
            sa.Column("user_agent", sa.Text(), nullable=True),
            sa.Column("host", sa.String(length=255), nullable=True),
            sa.Column("score_at_capture", sa.Integer(), nullable=True),
            sa.Column("verdict_at_capture", sa.String(length=20), nullable=True),
            sa.Column("reasons", sa.Text(), nullable=True),
            sa.Column("country_code", sa.String(length=5), nullable=True),
            sa.Column("country_name", sa.String(length=100), nullable=True),
            sa.Column("timestamp", sa.DateTime(timezone=True), nullable=True),
        )
        op.create_index("ix_agent_captures_client_ip", "agent_captures", ["client_ip"])
        op.create_index("ix_agent_captures_timestamp", "agent_captures", ["timestamp"])
        op.create_index("idx_agent_captures_ip_timestamp", "agent_captures", ["client_ip", "timestamp"])

    if not _has_table("agent_honeytokens"):
        op.create_table(
            "agent_honeytokens",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("token", sa.String(length=128), nullable=False),
            sa.Column("kind", sa.String(length=40), nullable=True),
            sa.Column("served_to_ip", sa.String(length=45), nullable=True),
            sa.Column("served_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("host", sa.String(length=255), nullable=True),
            sa.Column("used", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("used_from_ip", sa.String(length=45), nullable=True),
            sa.Column("used_request_uri", sa.Text(), nullable=True),
        )
        op.create_index("ix_agent_honeytokens_token", "agent_honeytokens", ["token"], unique=True)
        op.create_index("ix_agent_honeytokens_served_to_ip", "agent_honeytokens", ["served_to_ip"])
        op.create_index("ix_agent_honeytokens_used", "agent_honeytokens", ["used"])

    # Seed the settings (off by default) without clobbering any that already exist.
    for key, (value, description) in DEFAULT_SETTINGS.items():
        op.execute(
            sa.text(
                # updated_at too: the column has no server default, and the settings list
                # (GET /api/settings/) refused rows without one.
                "INSERT INTO settings (key, value, description, updated_at) VALUES (:k, :v, :d, now()) "
                "ON CONFLICT (key) DO NOTHING"
            ).bindparams(k=key, v=value, d=description)
        )


def downgrade() -> None:
    op.execute(
        sa.text("DELETE FROM settings WHERE key = ANY(:keys)").bindparams(keys=list(DEFAULT_SETTINGS.keys()))
    )
    if _has_table("agent_honeytokens"):
        op.drop_table("agent_honeytokens")
    if _has_table("agent_captures"):
        op.drop_table("agent_captures")
    if _has_table("agent_detections"):
        op.drop_table("agent_detections")
