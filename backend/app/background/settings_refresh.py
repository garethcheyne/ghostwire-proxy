"""Settings held in memory and reloaded once a minute: Ghostwire Analytics monitoring,
AI-agent detection and the LAN gateway addresses.

Started and stopped by app.background.start/stop (from main.py's lifespan)."""

import asyncio
import logging

from app.core.database import AsyncSessionLocal
from app.core.ghostwire_telemetry import heartbeat, job
from app.services import agent_detection_service, ghostwire_analytics, lan_gateway
from app.services.traffic_rollup_service import ensure_reroll

logger = logging.getLogger(__name__)


# Ghostwire Analytics monitoring settings: held in memory for the telemetry's export threads,
# reloaded after every save and once a minute (so another worker's save or a restore applies).
async def analytics_settings_refresh_loop():
    while True:
        try:
            await asyncio.sleep(ghostwire_analytics.REFRESH_SECONDS)
            heartbeat(job="analytics-settings-refresh")
            await ghostwire_analytics.refresh()
        except asyncio.CancelledError:
            break


async def agent_detection_settings_refresh_loop():
    passes = 0
    while True:
        try:
            await asyncio.sleep(agent_detection_service.REFRESH_SECONDS)
            heartbeat(job="agent-detection-settings-refresh")
            await agent_detection_service.refresh()
            # Once an hour: drop unused honeytokens past retention.
            passes += 1
            if passes % 60 == 0:
                from app.core.database import AsyncSessionLocal

                async with job("agent-honeytoken-purge"), AsyncSessionLocal() as session:
                    purged = await agent_detection_service.purge_stale_honeytokens(session)
                    if purged:
                        logger.info("Purged %d stale agent honeytokens", purged)
        except asyncio.CancelledError:
            break
        except Exception as e:  # keep the loop alive; the next pass retries
            logger.warning("Agent detection background pass failed: %s", e)


async def lan_gateway_auto_detect():
    # Once: the host's default gateway becomes the LAN gateway when no list was ever saved
    # and outside visitors are seen with their own addresses (see lan_gateway.auto_detect).
    from app.api.routes.waf import _notify_nginx_reload
    from app.core.ghostwire_telemetry import suppress_instrumentation

    with suppress_instrumentation():
        async with AsyncSessionLocal() as session:
            detected = await lan_gateway.auto_detect(session)
    if detected:
        await _notify_nginx_reload()


async def lan_gateway_refresh_loop():
    while True:
        try:
            heartbeat(job="lan-gateway-refresh")
            if lan_gateway.host_gateway():
                await lan_gateway_auto_detect()
            await lan_gateway.refresh()
            await ensure_reroll()
            await asyncio.sleep(lan_gateway.REFRESH_SECONDS)
        except asyncio.CancelledError:
            break
        except Exception as e:  # keep the loop alive; the next pass retries
            logger.warning("LAN gateway refresh failed: %s", e)
            await asyncio.sleep(lan_gateway.REFRESH_SECONDS)
