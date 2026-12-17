"""Mark LAN gateway (NAT loopback) traffic in the hourly rollups.

Enhancement 15. LAN devices that reach a site through its public hostname arrive from
the router's address; those addresses are listed in the `lan_gateway_ips` setting and
their traffic is left out of the dashboards unless "Show internal traffic" is on.
traffic_logs gets no column (internal is `client_ip` in the list, worked out at query
time), but the rollups can't answer that, so:

- traffic_rollup_hourly and traffic_rollup_method_hourly gain `internal boolean NOT NULL
  DEFAULT false`, part of the primary key;
- traffic_rollup_state gains `internal_ips` (the list the summaries were computed with,
  JSON; NULL = none).

Existing rows are all `internal = false`, which is right while the list is empty (a fresh
install, or production before the setting is saved). When the saved list differs from
`internal_ips`, the API re-rolls the retained window from raw rows in the background,
a day per transaction (traffic_rollup_service.ensure_reroll), so nothing here reads
traffic_logs. Adding a column with a constant default doesn't rewrite the table; the
primary key is rebuilt over the rollup only (hours x hosts x backends x statuses).

Idempotent: migration 0001 builds a fresh database from the live models, which already
have these columns.

The downgrade folds each internal row into its non-internal twin (sums the counters,
element-wise sums the latency histogram, keeps the later last_seen), so totals are
unchanged, then restores the old primary keys and drops the columns.

Revision ID: 0026
Revises: 0025
"""

import sqlalchemy as sa
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None

_HOURLY_KEY = ["bucket", "proxy_host_id", "upstream", "status"]
_METHOD_KEY = ["bucket", "proxy_host_id", "request_method"]


def _columns(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _pk(table: str) -> tuple[str | None, list[str]]:
    pk = sa.inspect(op.get_bind()).get_pk_constraint(table)
    return pk.get("name"), list(pk.get("constrained_columns") or [])


def _replace_pk(table: str, columns: list[str]) -> None:
    name, current = _pk(table)
    if current == columns:
        return
    if name:
        op.execute(f'ALTER TABLE {table} DROP CONSTRAINT "{name}"')
    op.execute(f"ALTER TABLE {table} ADD CONSTRAINT {table}_pkey PRIMARY KEY ({', '.join(columns)})")


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    for table, key in (("traffic_rollup_hourly", _HOURLY_KEY), ("traffic_rollup_method_hourly", _METHOD_KEY)):
        if table not in tables:
            continue
        if "internal" not in _columns(table):
            op.execute(f"ALTER TABLE {table} ADD COLUMN internal boolean NOT NULL DEFAULT false")
        _replace_pk(table, [*key, "internal"])
    if "traffic_rollup_state" in tables and "internal_ips" not in _columns("traffic_rollup_state"):
        op.execute("ALTER TABLE traffic_rollup_state ADD COLUMN internal_ips text")


def _merge_hourly() -> None:
    join = " AND ".join(f"f.{c} = t.{c}" for c in _HOURLY_KEY)
    sums = ", ".join(
        f"{c} = f.{c} + t.{c}"
        for c in ("requests", "bot_requests", "failovers", "bytes_sent", "bytes_received", "rt_count", "rt_sum")
    )
    op.execute(
        f"UPDATE traffic_rollup_hourly f SET {sums}, "
        "rt_hist = ARRAY(SELECT coalesce(a, 0) + coalesce(b, 0) "
        "FROM unnest(f.rt_hist, t.rt_hist) WITH ORDINALITY AS u(a, b, n) ORDER BY n), "
        "last_seen = GREATEST(f.last_seen, t.last_seen) "
        f"FROM traffic_rollup_hourly t WHERE f.internal = false AND t.internal = true AND {join}"
    )
    op.execute(
        "DELETE FROM traffic_rollup_hourly t WHERE t.internal = true AND EXISTS ("
        f"SELECT 1 FROM traffic_rollup_hourly f WHERE f.internal = false AND {join})"
    )
    op.execute("UPDATE traffic_rollup_hourly SET internal = false WHERE internal = true")


def _merge_methods() -> None:
    join = " AND ".join(f"f.{c} = t.{c}" for c in _METHOD_KEY)
    op.execute(
        "UPDATE traffic_rollup_method_hourly f SET requests = f.requests + t.requests "
        f"FROM traffic_rollup_method_hourly t WHERE f.internal = false AND t.internal = true AND {join}"
    )
    op.execute(
        "DELETE FROM traffic_rollup_method_hourly t WHERE t.internal = true AND EXISTS ("
        f"SELECT 1 FROM traffic_rollup_method_hourly f WHERE f.internal = false AND {join})"
    )
    op.execute("UPDATE traffic_rollup_method_hourly SET internal = false WHERE internal = true")


def downgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "traffic_rollup_hourly" in tables and "internal" in _columns("traffic_rollup_hourly"):
        _merge_hourly()
        _replace_pk("traffic_rollup_hourly", _HOURLY_KEY)
        op.execute("ALTER TABLE traffic_rollup_hourly DROP COLUMN internal")
    if "traffic_rollup_method_hourly" in tables and "internal" in _columns("traffic_rollup_method_hourly"):
        _merge_methods()
        _replace_pk("traffic_rollup_method_hourly", _METHOD_KEY)
        op.execute("ALTER TABLE traffic_rollup_method_hourly DROP COLUMN internal")
    if "traffic_rollup_state" in tables and "internal_ips" in _columns("traffic_rollup_state"):
        op.execute("ALTER TABLE traffic_rollup_state DROP COLUMN internal_ips")
