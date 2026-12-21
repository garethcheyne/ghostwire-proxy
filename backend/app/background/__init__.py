"""The background loops: started with the API (main.py's lifespan) and stopped with it.

Each runs forever in its own asyncio task and catches its own errors, so one failed pass
doesn't end it; its heartbeat (app.core.ghostwire_telemetry) shows it is still alive.

- settings_refresh: settings held in memory (analytics, AI-agent detection, LAN gateway);
- system: metrics, upstream health, update checks, container OS updates, certificates;
- backups: scheduled backups and their watchdog;
- security: firewall pushes, CDN ranges, GeoIP/ASN databases, IP enrichment, AbuseIPDB;
- data: analytics roll-ups and retention, traffic summaries, scheduled reports.
"""

import asyncio
import logging
from contextlib import suppress

from app.background import backups, data, security, settings_refresh, system

logger = logging.getLogger(__name__)

# (loop, what to log once it is started), in the order they start.
LOOPS = (
    (settings_refresh.analytics_settings_refresh_loop, None),
    (settings_refresh.agent_detection_settings_refresh_loop, None),
    (settings_refresh.lan_gateway_refresh_loop, None),
    (system.metrics_collection_loop, "Started background metrics collection task"),
    (backups.scheduled_backup_loop, "Started scheduled backup task"),
    (system.health_check_loop, "Started upstream health monitoring task"),
    (security.firewall_push_loop, "Started firewall push task"),
    (security.edge_block_import_loop, "Started Cloudflare block import task"),
    (security.trusted_proxy_refresh_loop, "Started trusted proxy range refresh task"),
    (security.geoip_update_loop, "Started GeoIP auto-update task"),
    (system.update_check_loop, "Started update check task"),
    (security.enrichment_backfill_loop, "Started IP enrichment backfill task"),
    (security.abuseipdb_blacklist_sync_loop, "Started AbuseIPDB blacklist sync task"),
    (security.abuseipdb_report_loop, "Started AbuseIPDB report task"),
    (data.data_retention_loop, "Started data retention cleanup task"),
    (data.traffic_rollup_loop, None),
    (data.report_schedule_loop, "Started scheduled report task"),
    (backups.backup_watchdog_loop, "Started backup watchdog task"),
    (system.container_auto_update_loop, "Started container auto-update task"),
    (system.certificate_renewal_loop, "Started certificate auto-renewal task"),
)


def start() -> list[asyncio.Task]:
    """Start every loop; returns their tasks for stop()."""
    tasks = []
    for loop, started in LOOPS:
        tasks.append(asyncio.create_task(loop(), name=loop.__name__))
        if started:
            logger.info(started)
    return tasks


async def stop(tasks: list[asyncio.Task]) -> None:
    """Cancel every loop (and a traffic re-roll in progress) and wait for them to end."""
    from app.services.traffic_rollup_service import cancel_reroll

    for task in tasks:
        task.cancel()
    cancel_reroll()
    for task in tasks:
        with suppress(asyncio.CancelledError):
            await task
