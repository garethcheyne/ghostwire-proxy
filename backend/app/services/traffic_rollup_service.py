"""Keeps traffic_rollup_hourly / traffic_rollup_method_hourly in step with traffic_logs.

Each run recomputes whole hours from raw rows: delete the hours' summary rows,
then insert them again from a GROUP BY. That makes a run idempotent and lets it
re-read the last couple of hours, picking up log lines that arrived late.

``traffic_rollup_state.rolled_until`` marks the end of what is summarised; every
hour before it is complete. Readers (traffic_query) take hours before it from the
rollup and everything after from traffic_logs, so a stalled or not-yet-started
job only makes queries slower, never wrong.

A first run on an existing install backfills from the oldest log row, one day
per transaction, oldest first, so it can stop and resume at any point.

Rows carry ``internal``: the request came from a LAN gateway address (enhancement 15,
app.services.lan_gateway). ``traffic_rollup_state.internal_ips`` records the list the
summaries were computed with (NULL: none). When the saved list differs, ``reroll``
recomputes every summarised hour from raw rows in the background, a day per
transaction (see ``ensure_reroll``).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import AsyncSessionLocal
from app.models.traffic_log import UPSTREAM_SQL
from app.services import lan_gateway
from app.services.traffic_query import FAILOVER_SQL, HIST_LEN, WB_SQL, floor_hour

logger = logging.getLogger(__name__)

# Hours re-read on every run, for log lines that reach the API late.
RECOMPUTE = timedelta(hours=2)
# One transaction covers at most this much (backfill steps).
STEP = timedelta(days=1)
# pg advisory lock id: only one process rolls up at a time.
_LOCK_ID = 0x6777_726F  # "gwro"

_HIST_COLS = ", ".join(f"count(*) FILTER (WHERE wb = {i})" for i in range(HIST_LEN))

_INSERT_HOURLY = """
INSERT INTO traffic_rollup_hourly
    (bucket, proxy_host_id, upstream, status, internal, requests, bot_requests, failovers, bytes_sent,
     bytes_received, rt_count, rt_sum, rt_hist, last_seen)
SELECT bucket, proxy_host_id, upstream, status, internal,
       count(*),
       count(*) FILTER (WHERE is_bot IS TRUE),
       count(*) FILTER (WHERE failover),
       coalesce(sum(bytes_sent), 0),
       coalesce(sum(bytes_received), 0),
       count(wb),
       coalesce(sum(response_time) FILTER (WHERE wb IS NOT NULL), 0),
       ARRAY[{hist}]::bigint[],
       max(timestamp)
FROM (
    SELECT date_trunc('hour', timestamp, 'UTC') AS bucket, proxy_host_id,
           {upstream} AS upstream, status, {internal} AS internal, is_bot, {failover} AS failover,
           bytes_sent, bytes_received,
           response_time, timestamp, {wb} AS wb
    FROM traffic_logs
    WHERE timestamp >= :start AND timestamp < :end
) r
GROUP BY 1, 2, 3, 4, 5
"""

_INSERT_METHODS = """
INSERT INTO traffic_rollup_method_hourly (bucket, proxy_host_id, request_method, internal, requests)
SELECT date_trunc('hour', timestamp, 'UTC'), proxy_host_id, request_method, {internal}, count(*)
FROM traffic_logs
WHERE timestamp >= :start AND timestamp < :end
GROUP BY 1, 2, 3, 4
"""


async def rebuild(db: AsyncSession, start: datetime, end: datetime, gateways: list[str] | None = None) -> None:
    """Recompute the summary rows for hours in [start, end) (hour-aligned).

    ``internal`` marks LAN gateway traffic (lan_gateway.sql_is_internal); the list is read
    from the settings table unless given, so every run uses the saved list, whichever
    worker runs it.
    """
    if gateways is None:
        gateways = await lan_gateway.load(db)
    params: dict = {"start": start, "end": end}
    internal = lan_gateway.sql_is_internal(gateways, lan_gateway.dict_adder(params))
    hourly = _INSERT_HOURLY.format(
        hist=_HIST_COLS, upstream=UPSTREAM_SQL, internal=internal, failover=FAILOVER_SQL, wb=WB_SQL
    )
    methods = _INSERT_METHODS.format(internal=internal)
    window = {"start": start, "end": end}
    await db.execute(text("DELETE FROM traffic_rollup_hourly WHERE bucket >= :start AND bucket < :end"), window)
    await db.execute(text("DELETE FROM traffic_rollup_method_hourly WHERE bucket >= :start AND bucket < :end"), window)
    await db.execute(text(hourly), params)
    await db.execute(text(methods), params)


async def _state(db: AsyncSession) -> datetime | None:
    return (await db.execute(text("SELECT rolled_until FROM traffic_rollup_state WHERE id = 1"))).scalar()


async def _set_state(db: AsyncSession, until: datetime) -> None:
    await db.execute(
        text(
            "INSERT INTO traffic_rollup_state (id, rolled_until, updated_at) VALUES (1, :u, now()) "
            "ON CONFLICT (id) DO UPDATE SET rolled_until = GREATEST(traffic_rollup_state.rolled_until, EXCLUDED.rolled_until), "
            "updated_at = now()"
        ),
        {"u": until},
    )


async def _try_lock(db: AsyncSession) -> bool:
    return bool((await db.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _LOCK_ID})).scalar())


async def refresh(
    now: datetime | None = None,
    *,
    max_steps: int = 1000,
    session_factory: Callable[[], AsyncSession] = AsyncSessionLocal,
) -> dict:
    """Bring the rollup up to the start of the current hour. Returns what it did."""
    now = now or datetime.now(UTC)
    current = floor_hour(now)
    steps = 0
    first_start: datetime | None = None
    end: datetime | None = None
    while steps < max_steps:
        async with session_factory() as db:
            if not await _try_lock(db):
                return {"status": "busy"}
            state = await _state(db)
            if state is None:
                oldest = (await db.execute(text("SELECT min(timestamp) FROM traffic_logs"))).scalar()
                start = floor_hour(oldest) if oldest else current
            elif steps == 0:
                start = min(state, current) - RECOMPUTE
            else:
                start = state
            if start >= current and state is not None:
                await db.commit()
                break
            end = min(current, start + STEP)
            if end > start:
                await rebuild(db, start, end)
            await _set_state(db, end)
            await db.commit()
            first_start = first_start or start
            steps += 1
            if end >= current:
                break
    return {"status": "ok", "from": first_start, "until": end, "steps": steps}


async def rebuild_hour_of(db: AsyncSession, ts: datetime) -> None:
    """Recompute the hour holding ``ts`` if it's already summarised (after a row
    in it was deleted). Runs in the caller's transaction."""
    state = await _state(db)
    hour = floor_hour(ts.astimezone(UTC))
    if state is not None and hour < state:
        await rebuild(db, hour, hour + timedelta(hours=1))


async def prune_before(db: AsyncSession, cutoff: datetime) -> None:
    """After retention deleted raw rows older than ``cutoff``: drop the hours
    wholly before it and recompute the one it cuts through, so the summaries
    describe exactly the rows that still exist."""
    hour = floor_hour(cutoff.astimezone(UTC))
    params = {"h": hour}
    await db.execute(text("DELETE FROM traffic_rollup_hourly WHERE bucket < :h"), params)
    await db.execute(text("DELETE FROM traffic_rollup_method_hourly WHERE bucket < :h"), params)
    await rebuild_hour_of(db, cutoff)


async def clear(db: AsyncSession) -> None:
    """Every traffic log was purged: the summaries go too."""
    await db.execute(text("DELETE FROM traffic_rollup_hourly"))
    await db.execute(text("DELETE FROM traffic_rollup_method_hourly"))


# ─── Re-roll after the LAN gateway list changes ───────────────────────────────

# One transaction re-rolls at most this much; each is time-limited.
REROLL_STEP = timedelta(days=1)
REROLL_STATEMENT_TIMEOUT_MS = 120_000
# Pause between steps, so the re-roll never hogs the database.
REROLL_PAUSE_SECONDS = 0.5
# How often a step waits for the minute job to release the rollup lock before giving up.
_LOCK_ATTEMPTS = 60

_reroll_task: asyncio.Task | None = None
_reroll_again = False


async def applied_gateways(db: AsyncSession) -> list[str]:
    """The LAN gateway list the summaries were computed with ([] when none)."""
    raw = (await db.execute(text("SELECT internal_ips FROM traffic_rollup_state WHERE id = 1"))).scalar()
    return lan_gateway.parse_stored(raw)


async def _set_applied(db: AsyncSession, gateways: list[str]) -> None:
    await db.execute(
        text(
            "INSERT INTO traffic_rollup_state (id, internal_ips, updated_at) VALUES (1, :v, now()) "
            "ON CONFLICT (id) DO UPDATE SET internal_ips = EXCLUDED.internal_ips, updated_at = now()"
        ),
        {"v": json.dumps(gateways)},
    )


def _same(a: list[str], b: list[str]) -> bool:
    return sorted(a) == sorted(b)


async def reroll(
    *,
    session_factory: Callable[[], AsyncSession] | None = None,
    pause: float = REROLL_PAUSE_SECONDS,
) -> dict:
    """Recompute every summarised hour with the saved LAN gateway list.

    A day per transaction, oldest first, under a statement timeout and the rollup lock
    (so it never races the minute job). Stops early with status "changed" if the saved
    list changes meanwhile (the caller starts again). Nothing summarised yet: the
    minute job will roll with the saved list, so this only records it.
    """
    from app.core.ghostwire_telemetry import heartbeat

    session_factory = session_factory or AsyncSessionLocal
    async with session_factory() as db:
        gateways = await lan_gateway.load(db)
        watermark = await _state(db)
        oldest = (await db.execute(text("SELECT min(timestamp) FROM traffic_logs"))).scalar()
        if watermark is None or oldest is None:
            await _set_applied(db, gateways)
            await db.commit()
            return {"status": "ok", "steps": 0}
        await db.commit()

    cursor = floor_hour(oldest.astimezone(UTC))
    steps = 0
    while True:
        async with session_factory() as db:
            for _ in range(_LOCK_ATTEMPTS):
                if await _try_lock(db):
                    break
                await db.rollback()
                await asyncio.sleep(1)
            else:
                return {"status": "busy", "steps": steps}
            if not _same(await lan_gateway.load(db), gateways):
                await db.rollback()
                return {"status": "changed", "steps": steps}
            until = await _state(db)
            if until is None or cursor >= until:
                await _set_applied(db, gateways)
                await db.commit()
                return {"status": "ok", "steps": steps}
            end = min(until, cursor + REROLL_STEP)
            await db.execute(text(f"SET LOCAL statement_timeout = {int(REROLL_STATEMENT_TIMEOUT_MS)}"))
            await rebuild(db, cursor, end, gateways)
            await db.commit()
        cursor = end
        steps += 1
        heartbeat(job="traffic-rollup-reroll")
        if pause:
            await asyncio.sleep(pause)


async def _reroll_until_settled(session_factory: Callable[[], AsyncSession] | None) -> None:
    global _reroll_again
    from app.core.ghostwire_telemetry import job

    while True:
        _reroll_again = False
        try:
            async with job("traffic-rollup-reroll"):
                result = await reroll(session_factory=session_factory)
            logger.info("Traffic rollup re-rolled for the LAN gateway list: %s", result)
            if result["status"] == "changed":
                _reroll_again = True
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.error("Traffic rollup re-roll failed: %s", e)
        if not _reroll_again:
            return


def request_reroll(session_factory: Callable[[], AsyncSession] | None = None) -> asyncio.Task:
    """Start the re-roll in the background; if one is already running, it starts over when it
    finishes (only ever one at a time)."""
    global _reroll_task, _reroll_again
    if _reroll_task is not None and not _reroll_task.done():
        _reroll_again = True
        return _reroll_task
    _reroll_task = asyncio.create_task(_reroll_until_settled(session_factory))
    return _reroll_task


def cancel_reroll() -> None:
    """Stop a running re-roll (shutdown). The next start re-rolls again (ensure_reroll)."""
    if _reroll_task is not None and not _reroll_task.done():
        _reroll_task.cancel()


def reroll_running() -> bool:
    return _reroll_task is not None and not _reroll_task.done()


async def ensure_reroll(session_factory: Callable[[], AsyncSession] | None = None) -> bool:
    """Start a re-roll if the saved LAN gateway list isn't the one the summaries were computed
    with (after the migration, a save, or a restart mid-re-roll). Returns whether one runs."""
    if reroll_running():
        return True
    async with (session_factory or AsyncSessionLocal)() as db:
        saved = await lan_gateway.load(db)
        applied = await applied_gateways(db)
    if _same(saved, applied):
        return False
    request_reroll(session_factory)
    return True
