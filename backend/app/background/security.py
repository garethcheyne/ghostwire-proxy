"""Defences: firewall pushes, CDN edge ranges, GeoIP/ASN databases, IP enrichment and
AbuseIPDB.

Started and stopped by app.background.start/stop (from main.py's lifespan)."""

import asyncio
import logging
from datetime import UTC, datetime

from sqlalchemy import select

from app.core.database import AsyncSessionLocal
from app.core.ghostwire_telemetry import heartbeat, job
from app.services import edge_blocks
from app.services.abuseipdb_report_service import submit_bulk_reports
from app.services.enrichment_service import backfill_enrichment, cleanup_stale_enrichments, sync_abuseipdb_blacklist
from app.services.firewall_service import sync_blocklist, wait_for_push_request
from app.services.network_ban import sync_cloudflare as sync_network_bans
from app.services.trusted_proxy_service import refresh_and_apply_ranges

logger = logging.getLogger(__name__)


# Send automatic bans to the connected firewalls as they happen
async def firewall_push_loop():
    """Push pending firewall bans: the moment one is committed, and every minute.

    A threat-score ban only queues its IP as "pending". Before this task, nothing
    sent it to the firewall until someone pressed Sync, so bans waited hours or
    days. The minute pass retries any the firewall refused or couldn't be reached for.
    """
    await asyncio.sleep(20)
    while True:
        heartbeat(job="firewall-push")
        try:
            async with job("firewall-push"), AsyncSessionLocal() as session:
                result = await sync_blocklist(session, notify=False)
                # Banned networks to Cloudflare: only calls it when the list has changed.
                networks = await sync_network_bans(session)
            if result["synced"] or result["failed"]:
                logger.info("Firewall push: %d pushed, %d failed", result["synced"], result["failed"])
            if networks["synced"] or networks["failed"]:
                logger.info("Banned networks: %d firewalls updated, %d failed", networks["synced"], networks["failed"])
        except asyncio.CancelledError:
            logger.info("Firewall push task cancelled")
            break
        except Exception as e:
            logger.error(f"Error pushing bans to firewalls: {e}")
        try:
            await wait_for_push_request(60)
        except asyncio.CancelledError:
            logger.info("Firewall push task cancelled")
            break


# Ban scanners that Cloudflare blocks at the edge
async def edge_block_import_loop():
    """Every 5 minutes, read the probes Cloudflare's "Ghostwire Block" rule blocked and record
    them as threat events, so those scanners are banned like any other (edge_blocks)."""
    await asyncio.sleep(90)
    while True:
        heartbeat(job="edge-block-import")
        try:
            async with job("edge-block-import"), AsyncSessionLocal() as session:
                result = await edge_blocks.import_all(session)
            if result["recorded"]:
                logger.info("Cloudflare blocks: %d probe(s) from %d IP(s) recorded", result["recorded"], result["ips"])
        except asyncio.CancelledError:
            logger.info("Cloudflare block import task cancelled")
            break
        except Exception as e:
            logger.error(f"Error reading Cloudflare's blocks: {e}")
        try:
            await asyncio.sleep(edge_blocks.POLL_SECONDS)
        except asyncio.CancelledError:
            logger.info("Cloudflare block import task cancelled")
            break


# Refresh the CDN edge ranges nginx trusts for real-client-IP headers
async def trusted_proxy_refresh_loop():
    """Keep Cloudflare/Imperva edge ranges current (checked daily).

    A stale list means either the CDN's own address gets logged and blocked
    as if it were the visitor, or a range we should no longer trust still is.
    """
    await asyncio.sleep(30)
    while True:
        heartbeat(job="trusted-proxy-ranges")
        try:
            async with job("trusted-proxy-ranges"), AsyncSessionLocal() as session:
                await refresh_and_apply_ranges(session)
        except asyncio.CancelledError:
            logger.info("Trusted proxy refresh task cancelled")
            break
        except Exception as e:
            logger.error(f"Error refreshing trusted proxy ranges: {e}")
        try:
            await asyncio.sleep(86400)
        except asyncio.CancelledError:
            logger.info("Trusted proxy refresh task cancelled")
            break


# GeoIP database auto-update (checks monthly)
async def geoip_update_loop():
    """Check and update GeoIP database. Runs an immediate check on startup
    (so fresh installs get a database without waiting 24 hours), then checks
    every 24 hours afterwards."""
    from app.services.geoip_service import get_db_info, update_database

    async def check_and_update():
        # The country database, and the ASN one banned networks need (network_ban).
        now = datetime.now(UTC)
        for which in ("country", "asn"):
            info = get_db_info(which)
            if not info["installed"]:
                logger.info(f"GeoIP {which} database not found, downloading...")
                result = await update_database(which)
                logger.info(f"GeoIP auto-update ({which}): {result['status']} - {result['message']}")
            elif info["last_modified"]:
                last_mod = datetime.fromisoformat(info["last_modified"])
                # If DB is older than 35 days, update it
                if (now - last_mod).days > 35:
                    logger.info(f"GeoIP {which} database is outdated, updating...")
                    result = await update_database(which)
                    logger.info(f"GeoIP auto-update ({which}): {result['status']} - {result['message']}")

    # Run an initial check immediately on startup so that fresh deployments
    # don't have to wait 24h for the first download (which causes nginx to
    # log "GeoIP database not found" warnings until then).
    try:
        async with job("geoip-update"):
            await check_and_update()
    except Exception as e:
        logger.error(f"Error in initial GeoIP check: {e}")

    while True:
        try:
            # Check every 24 hours
            await asyncio.sleep(86400)
            heartbeat(job="geoip-update")
            async with job("geoip-update"):
                await check_and_update()
        except asyncio.CancelledError:
            logger.info("GeoIP update task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in GeoIP updater: {e}")


# IP enrichment backfill — enrich traffic IPs that haven't been looked up yet
async def enrichment_backfill_loop():
    """Periodically backfill IP enrichment for traffic log IPs.

    Off by default. It walked every distinct client_ip in traffic_logs in
    batches of 40 every 5 minutes — around 480 AbuseIPDB /check calls an
    hour against a free tier of roughly 1,000 a day, which is why 641
    lookups in one day came back HTTP 429 and enrichment stopped working
    at all. Enrichment still happens on demand when an IP is actually
    looked at, which is the traffic that matters.

    Set the `enrichment_backfill_enabled` setting to "true" to turn the
    sweep back on — worth doing only with a paid AbuseIPDB plan, or with no
    AbuseIPDB key at all (ip-api.com is free and separately rate-limited).
    """
    await asyncio.sleep(30)
    cleanup_counter = 0
    while True:
        heartbeat(job="ip-enrichment-backfill")
        try:
            # Sleep after the session closes: sleeping inside it left the
            # transaction opened by the settings read idle for minutes,
            # which holds back vacuum (and is cut off by
            # idle_in_transaction_session_timeout).
            delay = 300
            async with AsyncSessionLocal() as session:
                from sqlalchemy import select as _select

                from app.models.setting import Setting as _Setting

                _row = (
                    await session.execute(_select(_Setting).where(_Setting.key == "enrichment_backfill_enabled"))
                ).scalar_one_or_none()
                _enabled = bool(_row and str(_row.value).strip().lower() in ("true", "1", "yes", "on"))

                if not _enabled:
                    # Still run the stale-record cleanup; it costs no API calls.
                    cleanup_counter += 1
                    if cleanup_counter >= 72:
                        cleanup_counter = 0
                        async with job("ip-enrichment-cleanup"):
                            await cleanup_stale_enrichments(session)
                    delay = 300
                else:
                    async with job("ip-enrichment-backfill"):
                        result = await backfill_enrichment(session)
                    if result["enriched"] > 0:
                        logger.info(
                            "IP enrichment backfill: enriched %d IPs, %d remaining",
                            result["enriched"],
                            result["remaining"],
                        )

                    # Run stale record cleanup every ~6 hours (72 iterations * 300s)
                    cleanup_counter += 1
                    if cleanup_counter >= 72:
                        cleanup_counter = 0
                        async with job("ip-enrichment-cleanup"), AsyncSessionLocal() as cleanup_session:
                            await cleanup_stale_enrichments(cleanup_session)

                    # All caught up: check again in 5 minutes; otherwise next batch soon.
                    delay = 300 if result["status"] == "complete" else 10
            await asyncio.sleep(delay)
        except asyncio.CancelledError:
            logger.info("IP enrichment backfill task cancelled")
            break
        except Exception as e:
            logger.error("Error in enrichment backfill: %s", e)
            await asyncio.sleep(60)


# AbuseIPDB blacklist sync — pulls the confidenceMinimum=75 blacklist into a
# local table so per-IP enrichment can check known-bad IPs for free instead
# of spending a metered /check call on every honeypot hit. sync_abuseipdb_blacklist()
# itself no-ops if synced within BLACKLIST_SYNC_MIN_INTERVAL, so it's safe to
# just check every hour and let it decide - that endpoint's own rate limit
# is far tighter than /check (as low as 5 req/day on some plans).
async def abuseipdb_blacklist_sync_loop():
    """Periodically refresh the local AbuseIPDB blacklist cache."""
    await asyncio.sleep(45)
    while True:
        heartbeat(job="abuseipdb-blacklist-sync")
        try:
            async with AsyncSessionLocal() as session:
                from app.models.setting import Setting

                setting_result = await session.execute(select(Setting).where(Setting.key == "abuseipdb_api_key"))
                setting = setting_result.scalar_one_or_none()
                if setting and setting.value:
                    async with job("abuseipdb-blacklist-sync"):
                        result = await sync_abuseipdb_blacklist(session, setting.value)
                    if result["status"] == "synced":
                        logger.info(
                            "AbuseIPDB blacklist sync: cached %d known-bad IPs",
                            result["count"],
                        )
        except asyncio.CancelledError:
            logger.info("AbuseIPDB blacklist sync task cancelled")
            break
        except Exception as e:
            logger.error("Error in AbuseIPDB blacklist sync: %s", e)
        await asyncio.sleep(3600)  # check hourly; sync itself is rate-limited internally


# AbuseIPDB reporting — submits confirmed attackers (ThreatActor rows that
# escalated to temp_blocked+) back to AbuseIPDB via /bulk-report. Opt-in:
# gated on the `abuseipdb_auto_report_enabled` setting (default off,
# toggle lives in Settings next to the API key). Trusted IPs are always
# excluded so testing from an admin's own IP never gets reported.
async def abuseipdb_report_loop():
    """Periodically report newly-escalated threat actors to AbuseIPDB."""
    await asyncio.sleep(60)
    while True:
        heartbeat(job="abuseipdb-report")
        try:
            async with AsyncSessionLocal() as session:
                from app.models.setting import Setting

                key_result = await session.execute(select(Setting).where(Setting.key == "abuseipdb_api_key"))
                key_setting = key_result.scalar_one_or_none()
                enabled_result = await session.execute(
                    select(Setting).where(Setting.key == "abuseipdb_auto_report_enabled")
                )
                enabled_setting = enabled_result.scalar_one_or_none()

                if key_setting and key_setting.value and enabled_setting and enabled_setting.value == "true":
                    async with job("abuseipdb-report"):
                        result = await submit_bulk_reports(session, key_setting.value)
                    if result["status"] == "reported":
                        logger.info(
                            "AbuseIPDB report: submitted %d IPs (%d accepted, %d rejected, %d skipped as trusted)",
                            result["submitted"],
                            result["accepted"],
                            result["rejected"],
                            result["skipped_trusted"],
                        )
        except asyncio.CancelledError:
            logger.info("AbuseIPDB report task cancelled")
            break
        except Exception as e:
            logger.error("Error in AbuseIPDB report loop: %s", e)
        await asyncio.sleep(3600)  # check hourly; sync itself is rate-limited internally
