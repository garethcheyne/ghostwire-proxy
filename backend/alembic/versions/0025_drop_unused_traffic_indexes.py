"""Drop two traffic_logs indexes nothing reads.

`idx_traffic_logs_upstream_host_ts` (backend host part + timestamp, 184 MB) and
`ix_traffic_logs_is_bot` (87 MB) showed 0 scans in production over 30 days
(pg_stat_user_indexes, 2026-12-17) but are updated on every proxied request's log
insert. Backend filters are answered from traffic_rollup_hourly, or on raw rows
within a time window through the timestamp indexes; nothing filters on is_bot alone
(a boolean is never selective enough for a B-tree here anyway).

Idempotent like 0024: DROP/CREATE ... IF EXISTS / IF NOT EXISTS. The downgrade puts
both back as 0008 and 0018 created them (on a large table that takes a while).

Revision ID: 0025
Revises: 0024
"""

from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None

# Same expression as app.models.traffic_log.UPSTREAM_HOST_SQL, copied so this
# migration keeps working whatever later happens to the model module.
_UPSTREAM_HOST_SQL = r"regexp_replace(regexp_replace(coalesce(upstream_addr, ''), '^.*,\s*', ''), ':[0-9]+$', '')"


def upgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_traffic_logs_upstream_host_ts")
    op.execute("DROP INDEX IF EXISTS ix_traffic_logs_is_bot")


def downgrade() -> None:
    op.execute("CREATE INDEX IF NOT EXISTS ix_traffic_logs_is_bot ON traffic_logs (is_bot)")
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_traffic_logs_upstream_host_ts "
        f"ON traffic_logs ({_UPSTREAM_HOST_SQL}, timestamp)"
    )
