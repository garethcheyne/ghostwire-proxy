"""Scheduled backups, and the watchdog that notices when they stop happening.

Started and stopped by app.background.start/stop (from main.py's lifespan)."""

import asyncio
import logging
from datetime import UTC, datetime

from croniter import croniter

from app.core.database import AsyncSessionLocal
from app.core.ghostwire_telemetry import heartbeat, job
from app.models.backup import Backup
from app.services.backup_service import backup_service

logger = logging.getLogger(__name__)


# Scheduled backup task
async def scheduled_backup_loop():
    """Check and run scheduled backups based on cron settings.

    `last_fired_slot` records which cron occurrence has already been served.
    Without it the same slot fired twice: the loop ticks every 60s and the
    window test used abs(), so a 02:00 backup matched at 01:59:47 (13s
    before the slot) and again at 02:00:56 (56s after it) — two full
    backups a minute apart, which also burned through the retention count
    at twice the intended rate. Observed on 2026-09-10 at 01:59:47 and
    02:00:56.
    """
    last_fired_slot: datetime | None = None

    while True:
        try:
            await asyncio.sleep(60)  # Check every minute
            heartbeat(job="scheduled-backup")
            async with AsyncSessionLocal() as session:
                settings_obj = await backup_service.get_settings(session)
                if not settings_obj.auto_backup_enabled:
                    continue

                # Work from the most recent scheduled occurrence at or
                # before now, rather than the next one. Seeding croniter
                # from `now - 1 minute` and taking get_next() only works
                # while a tick lands inside that minute — the loop sleeps
                # 60s *plus* however long the previous backup took, so
                # drift eventually pushes every tick past the window and
                # the backup is skipped for the day. get_prev() has no such
                # edge.
                now = datetime.now(UTC)
                try:
                    slot = croniter(settings_obj.schedule_cron, now).get_prev(datetime)
                except (ValueError, KeyError):
                    logger.error(f"Invalid cron expression: {settings_obj.schedule_cron}")
                    continue

                # Fire once per occurrence, only after it has arrived, and
                # only if it is still recent (so a restart does not replay
                # an occurrence from hours ago).
                age = (now - slot).total_seconds()
                if 0 <= age < 600 and slot != last_fired_slot:
                    last_fired_slot = slot
                    logger.info("Running scheduled backup...")
                    try:
                        async with job("scheduled-backup"):
                            created_backup = await backup_service.create_backup(
                                db=session,
                                backup_type="scheduled",
                                include_database=True,
                                include_certificates=True,
                                include_letsencrypt=True,
                                include_configs=True,
                                include_traffic_logs=settings_obj.include_traffic_logs,
                            )
                            # Run cleanup after scheduled backup
                            await backup_service.cleanup_old_backups(session)
                        logger.info("Scheduled backup completed successfully")
                        try:
                            from app.services.push_service import push_service

                            await push_service.notify_backup_completed(
                                backup_id=created_backup.id,
                                size_mb=round((created_backup.file_size or 0) / 1048576, 1),
                                db=session,
                            )
                        except Exception as notify_err:
                            logger.debug(f"Backup success notification skipped: {notify_err}")
                    except Exception as e:
                        logger.error(f"Scheduled backup failed: {e}")
                        # A silent backup failure is how the August purge became
                        # unrecoverable. Make it loud on every channel.
                        try:
                            from app.services.alert_service import dispatch_alert
                            from app.services.push_service import push_service

                            await push_service.notify_backup_failed(error=str(e), db=session)
                            await dispatch_alert(
                                db=session,
                                alert_type="backup_failed",
                                severity="critical",
                                title="Backup Failed",
                                message=f"The scheduled backup did not complete: {e}",
                                data={"error": str(e)},
                                skip_push=True,
                            )
                        except Exception as notify_err:
                            logger.error(f"Could not raise backup-failure alert: {notify_err}")
        except asyncio.CancelledError:
            logger.info("Scheduled backup task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in backup scheduler: {e}")


# Backup watchdog — a backup loop that dies is otherwise invisible: the
# per-run failure alert only fires if a run actually happens. This notices
# the absence of runs, which is how the August purge became unrecoverable.
async def backup_watchdog_loop():
    await asyncio.sleep(600)
    while True:
        heartbeat(job="backup-watchdog")
        try:
            async with job("backup-watchdog"), AsyncSessionLocal() as session:
                from sqlalchemy import func as _func
                from sqlalchemy import select as _select

                last = (
                    await session.execute(_select(_func.max(Backup.created_at)).where(Backup.status == "completed"))
                ).scalar()

                now = datetime.now(UTC)
                if last is not None:
                    if last.tzinfo is None:
                        last = last.replace(tzinfo=UTC)
                    age_hours = (now - last).total_seconds() / 3600
                else:
                    age_hours = None

                # 26h rather than 24h so a daily backup running slightly late
                # doesn't cry wolf every morning.
                if age_hours is None or age_hours > 26:
                    from app.services.alert_service import dispatch_alert

                    detail = (
                        "No successful backup has ever completed."
                        if age_hours is None
                        else f"The last successful backup was {age_hours:.0f} hours ago."
                    )
                    await dispatch_alert(
                        db=session,
                        alert_type="backup_stale",
                        severity="critical",
                        title="Backups Have Stopped",
                        message=f"{detail} The scheduled backup may have stopped running.",
                        data={"last_successful_backup_hours_ago": round(age_hours, 1) if age_hours else None},
                    )
                    logger.error("Backup watchdog: %s", detail)
        except asyncio.CancelledError:
            logger.info("Backup watchdog cancelled")
            break
        except Exception as e:
            logger.error(f"Error in backup watchdog: {e}")
        # Once every 6 hours is enough to catch a stalled backup loop.
        await asyncio.sleep(21600)
