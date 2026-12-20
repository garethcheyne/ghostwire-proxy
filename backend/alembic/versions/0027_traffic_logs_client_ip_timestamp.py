"""Index traffic_logs by (client_ip, timestamp) in place of client_ip alone.

The Security page asks, for each attack, what one IP's requests got between two times.
With only `ix_traffic_logs_client_ip` Postgres scanned the whole table for that (a week
of attacks: 4.8M rows, 8 s in production on 2026-12-20). The composite index answers it
with one range scan per attack, and still serves every lookup by client_ip alone, so the
old index is dropped: one index per row written, as before.

Both statements run CONCURRENTLY, outside the migration's transaction, so the proxy keeps
logging requests while the index builds (production: well under a minute). A build that
was interrupted leaves an INVALID index behind; it is dropped and built again, so running
this again after a failure finishes the job.

Idempotent like 0024/0025 (IF [NOT] EXISTS). Migration 0001 builds a fresh database from
the live models, which already declare the composite index. Older code runs fine on the
upgraded database (lookups by client_ip use the composite index), so a rollback without
restoring the database is safe. The downgrade builds the old index back first.

Revision ID: 0027
Revises: 0026
"""

from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None

NEW = "idx_traffic_logs_client_ip_ts"
OLD = "ix_traffic_logs_client_ip"


def _drop_if_invalid(name: str) -> None:
    op.execute(
        f"""DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
                       WHERE c.relname = '{name}' AND NOT i.indisvalid) THEN
                EXECUTE 'DROP INDEX {name}';
            END IF;
        END $$"""  # noqa: S608  fixed index names only
    )


def upgrade() -> None:
    with op.get_context().autocommit_block():
        _drop_if_invalid(NEW)
        op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {NEW} ON traffic_logs (client_ip, timestamp)")
        op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {OLD}")


def downgrade() -> None:
    with op.get_context().autocommit_block():
        _drop_if_invalid(OLD)
        op.execute(f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {OLD} ON traffic_logs (client_ip)")
        op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {NEW}")
