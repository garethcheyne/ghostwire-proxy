"""Data upkeep: analytics roll-ups and retention, the traffic page summaries and the
scheduled report emails.

Started and stopped by app.background.start/stop (from main.py's lifespan)."""

import asyncio
import logging
from datetime import UTC, datetime

from sqlalchemy import func, select

from app.core.database import AsyncSessionLocal
from app.core.ghostwire_telemetry import heartbeat, job
from app.services.analytics_service import aggregate_daily, aggregate_geo, aggregate_hourly
from app.services.report_scheduler import run_due_schedules
from app.services.retention_service import run_retention_cleanup
from app.services.traffic_rollup_service import refresh as refresh_traffic_rollup

logger = logging.getLogger(__name__)


# Data retention cleanup — prune old traffic_logs, threat_events, audit_logs daily
async def roll_up_analytics(hours_back: int = 3, days_back: int = 2) -> None:
    """Summarise traffic_logs into the analytics_* tables.

    Deliberately called from inside the retention loop, immediately before the
    prune: rolling up has to happen before rows are deleted, and making that
    ordering structural is safer than running two loops that merely happen to
    be scheduled apart.
    """
    async with AsyncSessionLocal() as session:
        h = await aggregate_hourly(session, hours_back=hours_back)
        d = await aggregate_daily(session, days_back=days_back)
        g = await aggregate_geo(session, days_back=days_back)
    logger.info(f"Analytics rollup: {h} hourly, {d} daily, {g} geo rows")


async def _daily_backfill_days() -> int:
    """Days back to the newest analytics_daily row (2..90; 90 when there is none)."""

    from app.models.analytics import AnalyticsDaily

    async with AsyncSessionLocal() as session:
        newest = (await session.execute(select(func.max(AnalyticsDaily.date)))).scalar()
    if not newest:
        return 90
    gap = (datetime.now(UTC).date() - datetime.strptime(newest, "%Y-%m-%d").date()).days
    return max(2, min(90, gap + 1))


async def data_retention_loop():
    """Roll traffic up into analytics, then prune, once per hour."""
    # Wait 5 minutes on startup before first run
    await asyncio.sleep(300)

    # Backfill so traffic already sitting in the table is summarised before
    # the first prune ever removes it. Only from the last day already
    # summarised: re-reading 90 days of raw rows on every restart was the
    # heaviest thing the API did to the database.
    try:
        async with job("analytics-rollup"):
            await roll_up_analytics(hours_back=72, days_back=await _daily_backfill_days())
    except Exception as e:
        logger.error(f"Initial analytics backfill failed: {e}")

    while True:
        heartbeat(job="data-retention")
        try:
            # Summarise first — anything pruned below is gone for good.
            async with job("analytics-rollup"):
                await roll_up_analytics()
        except asyncio.CancelledError:
            logger.info("Data retention task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in analytics rollup: {e}")
        try:
            async with job("data-retention"):
                summary = await run_retention_cleanup()
            total_deleted = sum(v.get("deleted", 0) for v in summary.values() if isinstance(v, dict))
            if total_deleted > 0:
                logger.info(f"Data retention cleanup: removed {total_deleted} total rows")
            else:
                logger.debug("Data retention cleanup: nothing to prune")
        except asyncio.CancelledError:
            logger.info("Data retention task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in data retention cleanup: {e}")
        # Run every hour
        await asyncio.sleep(3600)


# Traffic page summaries (traffic_rollup_hourly): bring them up to the current
# hour every minute. The first run backfills from the oldest log, a day per step.
async def traffic_rollup_loop():
    await asyncio.sleep(20)
    while True:
        heartbeat(job="traffic-rollup")
        try:
            async with job("traffic-rollup"):
                result = await refresh_traffic_rollup()
            if result.get("steps", 0) > 3:
                logger.info(f"Traffic rollup caught up: {result}")
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Traffic rollup failed: {e}")
        await asyncio.sleep(60)


# Scheduled report emails — per-host traffic reports on a daily/weekly/monthly
# cadence. Checked hourly; each schedule tracks its own last_sent_at, so a
# restart or a missed tick doesn't skip a report.
async def report_schedule_loop():
    # Let the app settle before the first check; reports are never urgent.
    await asyncio.sleep(180)
    while True:
        heartbeat(job="scheduled-reports")
        try:
            async with job("scheduled-reports"), AsyncSessionLocal() as session:
                sent = await run_due_schedules(session)
            if sent:
                logger.info("Scheduled reports: sent %d", sent)
        except asyncio.CancelledError:
            logger.info("Report schedule task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in report scheduler: {e}")
        await asyncio.sleep(3600)
