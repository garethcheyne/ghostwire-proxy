"""The host and the app: metrics, upstream health, update checks, container OS updates
and certificate renewal.

Started and stopped by app.background.start/stop (from main.py's lifespan)."""

import asyncio
import json
import logging
from datetime import UTC, datetime

from croniter import croniter

from app.core.database import AsyncSessionLocal
from app.core.ghostwire_telemetry import heartbeat, job
from app.core.redis import get_redis as _get_redis
from app.core.version import APP_VERSION
from app.services.certificate_service import check_expiring_certificates, renew_and_deploy_certificate
from app.services.health_service import run_health_checks
from app.services.system_service import system_monitor_service
from app.services.update_service import update_service

logger = logging.getLogger(__name__)


# Start background metrics collection task
async def metrics_collection_loop():
    """Periodically collect system metrics."""
    while True:
        try:
            await asyncio.sleep(60)  # Collect every 60 seconds
            heartbeat(job="system-metrics")
            async with job("system-metrics"):
                await system_monitor_service.collect_and_store_metrics()
        except asyncio.CancelledError:
            logger.info("Metrics collection task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in metrics collection: {e}")


# Upstream health monitoring — notifies when a proxy host goes down or recovers
async def health_check_loop():
    """Probe every enabled host's upstream and alert on state changes."""
    # Let nginx and the upstreams settle after a restart before the first
    # probe, so a slow-starting backend isn't reported as an outage.
    await asyncio.sleep(90)
    while True:
        heartbeat(job="upstream-health-checks")
        try:
            async with job("upstream-health-checks"), AsyncSessionLocal() as session:
                await run_health_checks(session)
        except asyncio.CancelledError:
            logger.info("Health check task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in health check loop: {e}")
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            logger.info("Health check task cancelled")
            break


# Update check loop — checks GitHub releases + Docker Hub digests
async def update_check_loop():
    """Periodically check for app and base image updates."""
    # Wait 2 minutes on startup before first check
    await asyncio.sleep(120)
    while True:
        heartbeat(job="update-check")
        try:
            async with AsyncSessionLocal() as session:
                update_settings = await update_service.get_settings(session)
                if not update_settings.auto_check_enabled:
                    await session.commit()  # don't sit idle inside a transaction while sleeping
                    await asyncio.sleep(3600)
                    continue

                # Check if enough time has elapsed since last check
                now = datetime.now(UTC)
                if (
                    update_settings.last_check
                    and (now - update_settings.last_check).total_seconds() < update_settings.check_interval_hours * 3600
                ):
                    await session.commit()  # don't sit idle inside a transaction while sleeping
                    await asyncio.sleep(600)  # Re-check eligibility in 10 min
                    continue

                logger.info("Running scheduled update check...")

                async with job("update-check"):
                    # Check app updates
                    app_result = await update_service.check_for_app_updates(session)

                    # Check base image updates
                    base_results = await update_service.check_for_base_image_updates(session)
                base_updates = [r for r in base_results if r.get("update_available")]

                # Cache results in Redis for fast frontend polling
                try:
                    redis = await _get_redis()
                    cache = {
                        "checked_at": now.isoformat(),
                        "app_update_available": str(app_result.get("update_available", False)),
                        "app_latest_version": app_result.get("latest_version") or "",
                        "app_current_version": app_result.get("current_version", APP_VERSION),
                        "base_image_updates": str(len(base_updates)),
                        "base_image_details": json.dumps(
                            [{"container": r["container"], "image": r["image"]} for r in base_updates]
                        ),
                    }
                    await redis.hset("ghostwire:update_check", mapping=cache)
                    # Expire after 2x check interval
                    await redis.expire("ghostwire:update_check", update_settings.check_interval_hours * 7200)
                except Exception as e:
                    logger.debug(f"Failed to cache update check results: {e}")

                # Update last_check timestamp
                update_settings.last_check = now
                await session.commit()

                # Auto-update base images if enabled and updates found
                if update_settings.auto_update_security and base_updates:
                    logger.info(
                        f"Auto-updating {len(base_updates)} base image(s): "
                        f"{', '.join(r['container'] for r in base_updates)}"
                    )
                    for img in base_updates:
                        try:
                            await update_service.request_base_image_update(
                                db=session,
                                container_name=img["container"],
                                user_id="system-auto-update",
                            )
                            # Wait for each update to complete before next
                            await session.commit()  # don't sit idle inside a transaction while sleeping
                            await asyncio.sleep(120)
                        except ValueError as e:
                            logger.warning(f"Auto-update skipped for {img['container']}: {e}")

                if app_result.get("update_available"):
                    logger.info(f"App update available: v{APP_VERSION} → v{app_result['latest_version']}")
                if base_updates:
                    logger.info(f"Base image updates available: {', '.join(r['container'] for r in base_updates)}")

            # Sleep for the configured interval
            await asyncio.sleep(update_settings.check_interval_hours * 3600)

        except asyncio.CancelledError:
            logger.info("Update check task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in update checker: {e}")
            await asyncio.sleep(3600)  # Retry in 1 hour on error


# Automatic OS package updates inside the containers.
#
# Deliberately centralised here rather than as a crontab inside each image.
# Two of the six containers are official images (postgres, redis) that we
# do not build, so an in-image cron entry could never cover them, and three
# more would need cron installed purely for this. The API already holds the
# Docker socket and the exec plumbing the scanner uses, so one scheduler
# covers everything and the result is visible, alertable and switchable
# from the UI instead of buried in an image.
#
# Off by default, security-only, and postgres is never upgraded in place —
# swapping libraries under a running database is not worth the risk when
# watchtower already replaces that image wholesale.
async def container_auto_update_loop():
    from app.api.routes.containers import _set_setting, get_auto_update_policy
    from app.services.container_security_service import apply_updates_all

    last_fired_slot: datetime | None = None
    await asyncio.sleep(120)

    while True:
        heartbeat(job="container-package-update")
        try:
            async with AsyncSessionLocal() as session:
                policy = await get_auto_update_policy(session)
                if not policy["enabled"]:
                    await session.commit()  # don't sit idle inside a transaction while sleeping
                    await asyncio.sleep(300)
                    continue

                now = datetime.now(UTC)
                try:
                    slot = croniter(policy["cron"], now).get_prev(datetime)
                except (ValueError, KeyError):
                    logger.error("Invalid container update cron: %s", policy["cron"])
                    await session.commit()  # don't sit idle inside a transaction while sleeping
                    await asyncio.sleep(300)
                    continue

                if not (0 <= (now - slot).total_seconds() < 600) or slot == last_fired_slot:
                    await session.commit()  # don't sit idle inside a transaction while sleeping
                    await asyncio.sleep(60)
                    continue

                last_fired_slot = slot
                excluded = set(policy["excluded"]) | set(policy["always_excluded"])
                logger.info("Running scheduled container package update...")

                async with job("container-package-update"):
                    results = await apply_updates_all(
                        security_only=policy["security_only"],
                        excluded=excluded,
                    )
                upgraded = sum(r.get("upgraded", 0) or 0 for r in results)
                failures = [r for r in results if r.get("error") and not r.get("skipped")]

                await _set_setting(session, "container_auto_update_last_run", now.isoformat())
                await _set_setting(
                    session,
                    "container_auto_update_last_result",
                    json.dumps(
                        {
                            "upgraded": upgraded,
                            "failed": [f["container"] for f in failures],
                            "containers": len(results),
                        }
                    ),
                )
                logger.info(
                    "Container update run: %d packages upgraded across %d containers, %d failed",
                    upgraded,
                    len(results),
                    len(failures),
                )

                if failures:
                    from app.services.alert_service import dispatch_alert

                    await dispatch_alert(
                        db=session,
                        alert_type="container_update_failed",
                        severity="warning",
                        title="Container Package Update Failed",
                        message=(
                            f"{len(failures)} container(s) could not be updated: "
                            + ", ".join(f["container"] for f in failures)
                        ),
                        data={f["container"]: f.get("error") for f in failures},
                    )
        except asyncio.CancelledError:
            logger.info("Container auto-update task cancelled")
            break
        except Exception as e:
            logger.error("Error in container auto-update: %s", e)
            await asyncio.sleep(300)


# Certificate auto-renewal — checks for Let's Encrypt certs nearing expiry
# and renews + deploys (writes cert files, regenerates nginx configs,
# reloads nginx) them automatically. Previously renewal only happened if
# someone clicked "Renew" in the UI, which is why certs were quietly
# expiring despite "auto renew" being on.
async def certificate_renewal_loop():
    """Periodically renew Let's Encrypt certificates approaching expiry."""
    # Wait 2 minutes on startup before first check
    await asyncio.sleep(120)
    while True:
        heartbeat(job="certificate-renewal")
        try:
            async with job("certificate-check"), AsyncSessionLocal() as session:
                due = await check_expiring_certificates(
                    session,
                    days_before_expiry=30,
                    send_notifications=True,
                )

            if due:
                logger.info(
                    "Certificate auto-renewal: %d certificate(s) due for renewal",
                    len(due),
                )
                for cert in due:
                    domain = cert.domain_names[0] if cert.domain_names else cert.id
                    try:
                        async with job("certificate-renewal"):
                            success, message = await renew_and_deploy_certificate(cert.id)
                        if success:
                            logger.info("Certificate auto-renewal: renewed %s", domain)
                        else:
                            logger.warning(
                                "Certificate auto-renewal: failed to renew %s: %s",
                                domain,
                                message,
                            )
                    except Exception as e:
                        logger.error("Certificate auto-renewal: error renewing %s: %s", domain, e)
            else:
                logger.debug("Certificate auto-renewal: nothing due")
        except asyncio.CancelledError:
            logger.info("Certificate auto-renewal task cancelled")
            break
        except Exception as e:
            logger.error(f"Error in certificate auto-renewal: {e}")
        # Re-check every 12 hours
        await asyncio.sleep(43200)
