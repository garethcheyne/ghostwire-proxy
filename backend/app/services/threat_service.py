"""Threat detection and response service."""

import asyncio
import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import DateTime, Integer, and_, cast, func, literal, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.firewall import FirewallBlocklist
from app.models.waf import ThreatActor, ThreatEvent, ThreatThreshold

logger = logging.getLogger(__name__)

# GeoIP lookup helper
_geoip_reader = None


def _get_geoip_reader():
    global _geoip_reader
    if _geoip_reader is not None:
        return _geoip_reader
    try:
        import os

        import geoip2.database

        db_path = os.environ.get("GEOIP_DB_PATH", "/data/geoip/GeoLite2-Country.mmdb")
        if os.path.exists(db_path):
            _geoip_reader = geoip2.database.Reader(db_path)
            logger.info(f"GeoIP database loaded: {db_path}")
        else:
            _geoip_reader = False  # Mark as unavailable
            logger.warning(f"GeoIP database not found: {db_path}")
    except Exception as e:
        _geoip_reader = False
        logger.warning(f"GeoIP init failed: {e}")
    return _geoip_reader


def lookup_country(ip: str) -> tuple[str | None, str | None]:
    """Return (country_code, country_name) for an IP, or (None, None)."""
    reader = _get_geoip_reader()
    if not reader:
        return None, None
    try:
        resp = reader.country(ip)
        return resp.country.iso_code, resp.country.name
    except Exception:
        return None, None


_background_tasks: set[asyncio.Task] = set()


def _send_push_notification_background(coro):
    """Fire and forget a push notification (don't block the main flow)."""
    try:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Called outside the event loop (a script): run it to completion here.
            asyncio.run(coro)
            return
        # Keep a reference until it finishes, or the task can be garbage collected mid-run.
        task = loop.create_task(coro)
        _background_tasks.add(task)
        task.add_done_callback(_background_tasks.discard)
    except Exception as e:
        logger.debug(f"Could not send push notification: {e}")


# An "under attack" alert is about volume across the whole fleet, not any one
# actor: this many threat events inside the window trips it.
UNDER_ATTACK_EVENTS_PER_MINUTE = 60
# Don't re-announce the same ongoing attack every few seconds.
UNDER_ATTACK_COOLDOWN_SECONDS = 900
_last_under_attack_alert: datetime | None = None


# Severity score mapping
SEVERITY_SCORES = {
    "low": 10,
    "medium": 25,
    "high": 50,
    "critical": 100,
}

# A threat score halves for every this-many hours an IP stays quiet. Without it the score
# only ever grew (one test IP reached 372,950), so any threshold on it would in time catch
# every IP that ever tripped a rule. A sustained attack still climbs, because events keep
# arriving faster than it decays.
SCORE_HALF_LIFE_HOURS = 24


def decayed_score(score: int, last_seen: datetime | None, now: datetime) -> int:
    """`score` after the decay for the time since `last_seen` (the SQL in
    record_threat_event computes the same thing; this is its reference)."""
    if not score or last_seen is None:
        return score or 0
    hours = max((now - last_seen).total_seconds(), 0) / 3600
    return round(score * 0.5 ** (hours / SCORE_HALF_LIFE_HOURS))


async def record_threat_event(
    db: AsyncSession,
    client_ip: str,
    category: str,
    severity: str,
    action_taken: str,
    request_method: str | None = None,
    request_uri: str | None = None,
    request_headers: str | None = None,
    matched_payload: str | None = None,
    user_agent: str | None = None,
    host: str | None = None,
    proxy_host_id: str | None = None,
    rule_id: str | None = None,
    rule_name: str | None = None,
    country_code: str | None = None,
    country_name: str | None = None,
) -> ThreatEvent:
    """Record a threat event and update the threat actor profile."""
    # Create event
    event = ThreatEvent(
        proxy_host_id=proxy_host_id,
        client_ip=client_ip,
        rule_id=rule_id,
        rule_name=rule_name,
        category=category,
        severity=severity,
        action_taken=action_taken,
        request_method=request_method,
        request_uri=request_uri,
        request_headers=request_headers,
        matched_payload=matched_payload,
        user_agent=user_agent,
        host=host,
    )
    db.add(event)

    # Skip score escalation for blocked_ip events to prevent feedback loop:
    # blocked → log event → score up → re-block → more blocked events
    if category == "blocked_ip":
        await db.commit()
        return event

    # Update or create the threat actor, atomically.
    #
    # This used to SELECT, then INSERT when nothing came back. Two threat events
    # for the same not-yet-seen IP arriving together both saw "no row" and both
    # inserted, so one lost the race on ix_threat_actors_ip_address, the request
    # 500'd, and that threat event was silently dropped — a request the WAF had
    # blocked went unrecorded. Observed at roughly 1 in 12 calls to
    # /api/internal/threats/log, which is exactly the shape of traffic that
    # produces concurrent hits: an attacker sending several probes at once.
    #
    # ON CONFLICT DO UPDATE lets Postgres settle it: whoever gets there second
    # increments the existing row instead of failing. The counters are computed
    # from the stored column rather than a value read earlier, so no update is
    # lost either.
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == client_ip))
    existing = result.scalar_one_or_none()

    now = datetime.now(UTC)
    score_delta = SEVERITY_SCORES.get(severity, 25)

    # Resolve country: prefer passed-in values from Lua GeoIP, fall back to local lookup
    cc, cn = country_code, country_name
    if not cc and (not existing or not existing.country_code):
        cc, cn = lookup_country(client_ip)

    # The stored score decays for the time since the IP was last seen, then this event's
    # points are added (see SCORE_HALF_LIFE_HOURS). Computed in the UPDATE from the stored
    # columns, so concurrent events don't lose increments.
    now_ts = literal(now, DateTime(timezone=True))
    quiet_seconds = func.greatest(
        func.extract("epoch", now_ts - func.coalesce(ThreatActor.last_seen, now_ts)),
        0,
    )
    # Rounded, not floored: a flooring decay lost a point on every event, even ones a
    # millisecond apart (49.999 -> 49).
    decayed = cast(
        func.round(
            func.coalesce(ThreatActor.threat_score, 0)
            * func.power(0.5, quiet_seconds / (SCORE_HALF_LIFE_HOURS * 3600.0))
        ),
        Integer,
    )

    stmt = (
        pg_insert(ThreatActor)
        .values(
            id=str(uuid.uuid4()),
            ip_address=client_ip,
            total_events=1,
            threat_score=score_delta,
            first_seen=now,
            last_seen=now,
            country_code=cc,
            country_name=cn,
            current_status="monitored",
            created_at=now,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=["ip_address"],
            set_={
                "total_events": func.coalesce(ThreatActor.total_events, 0) + 1,
                "threat_score": decayed + score_delta,
                "last_seen": now,
                "updated_at": now,
                # Only fill the country in; never overwrite one already known.
                "country_code": func.coalesce(ThreatActor.country_code, cc),
                "country_name": func.coalesce(ThreatActor.country_name, cn),
            },
        )
    )
    await db.execute(stmt)
    await db.flush()

    # Re-read so threshold evaluation sees the committed counters, including
    # any increment applied concurrently by another request.
    actor = (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == client_ip))).scalar_one()
    await db.refresh(actor)

    # Evaluate thresholds
    await evaluate_thresholds(db, actor)

    await db.commit()

    # Send push notification for high/critical severity threats
    if severity in ("high", "critical"):
        try:
            from app.services.push_service import push_service

            _send_push_notification_background(
                push_service.notify_threat_detected(
                    ip=client_ip,
                    threat_type=category,
                    severity=severity,
                    threat_id=event.id,
                )
            )
        except Exception as e:
            logger.debug(f"Push notification skipped: {e}")

    await _maybe_notify_under_attack(db)

    return event


async def _maybe_notify_under_attack(db: AsyncSession) -> None:
    """Raise a fleet-wide "under attack" alert when event volume spikes.

    Per-event notifications answer "who did this"; this one answers "is the
    whole site being hit right now", which is a different question and the one
    worth waking someone up for.
    """
    global _last_under_attack_alert

    now = datetime.now(UTC)
    if _last_under_attack_alert and (now - _last_under_attack_alert).total_seconds() < UNDER_ATTACK_COOLDOWN_SECONDS:
        return

    window_start = now - timedelta(minutes=1)
    try:
        count_result = await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.timestamp >= window_start))
        events_per_minute = int(count_result.scalar() or 0)
        if events_per_minute < UNDER_ATTACK_EVENTS_PER_MINUTE:
            return

        ip_result = await db.execute(
            select(ThreatEvent.client_ip)
            .where(ThreatEvent.timestamp >= window_start)
            .group_by(ThreatEvent.client_ip)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(10)
        )
        source_ips = [row[0] for row in ip_result.all()]

        category_result = await db.execute(
            select(ThreatEvent.category)
            .where(ThreatEvent.timestamp >= window_start)
            .group_by(ThreatEvent.category)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(1)
        )
        top_category = category_result.scalar() or "mixed"

        _last_under_attack_alert = now
        logger.warning(
            f"Under attack: {events_per_minute} threat events/min, "
            f"top category={top_category}, sources={source_ips[:3]}"
        )

        from app.services.push_service import push_service

        _send_push_notification_background(
            push_service.notify_under_attack(
                attack_type=top_category,
                requests_per_minute=events_per_minute,
                source_ips=source_ips,
            )
        )
    except Exception as e:
        logger.debug(f"Under-attack check skipped: {e}")


async def evaluate_thresholds(db: AsyncSession, actor: ThreatActor) -> None:
    """Evaluate threat thresholds and escalate response if needed."""
    result = await db.execute(
        select(ThreatThreshold).where(ThreatThreshold.enabled == True).order_by(ThreatThreshold.priority.desc())
    )
    thresholds = result.scalars().all()

    now = datetime.now(UTC)

    for threshold in thresholds:
        triggered = False

        # Check by threat score
        if threshold.threat_score and actor.threat_score >= threshold.threat_score:
            triggered = True

        # Check by event count within time window
        if threshold.events_count and threshold.time_window_minutes:
            window_start = now - timedelta(minutes=threshold.time_window_minutes)
            count_result = await db.execute(
                select(func.count(ThreatEvent.id)).where(
                    and_(
                        ThreatEvent.client_ip == actor.ip_address,
                        ThreatEvent.timestamp >= window_start,
                    )
                )
            )
            event_count = count_result.scalar() or 0
            if event_count >= threshold.events_count:
                triggered = True

        if triggered:
            await apply_response(db, actor, threshold.response_action, threshold.temp_block_duration_minutes)
            break  # Only apply the highest priority threshold


async def apply_response(
    db: AsyncSession,
    actor: ThreatActor,
    action: str,
    temp_block_minutes: int | None = None,
) -> None:
    """Apply a threat response action to an actor."""
    now = datetime.now(UTC)

    # Only escalate, never downgrade
    status_levels = {
        "monitored": 0,
        "warned": 1,
        "temp_blocked": 2,
        "perm_blocked": 3,
        "firewall_banned": 4,
    }
    current_level = status_levels.get(actor.current_status, 0)
    # An expired temporary block still reads "temp_blocked". Counting it as a live block
    # meant an IP whose block had run out could never be temporarily blocked again.
    if actor.current_status == "temp_blocked" and actor.temp_block_until and actor.temp_block_until <= now:
        current_level = 0

    if action == "warn" and current_level < 1:
        actor.current_status = "warned"
        actor.updated_at = now
    elif action == "temp_block" and current_level < 2:
        actor.current_status = "temp_blocked"
        actor.temp_block_until = now + timedelta(minutes=temp_block_minutes or 60)
        actor.updated_at = now
    elif action == "perm_block" and current_level < 3:
        actor.current_status = "perm_blocked"
        actor.perm_blocked_at = now
        actor.updated_at = now
    elif action == "firewall_ban" and current_level < 4:
        actor.current_status = "firewall_banned"
        actor.firewall_banned_at = now
        actor.updated_at = now

        # Add to firewall blocklist only if not already present
        existing = await db.execute(
            select(FirewallBlocklist).where(
                FirewallBlocklist.ip_address == actor.ip_address,
                FirewallBlocklist.status.in_(["pending", "pushed"]),
            )
        )
        from app.services.firewall_service import is_bannable

        if not existing.scalars().first() and is_bannable(actor.ip_address):
            blocklist_entry = FirewallBlocklist(
                threat_actor_id=actor.id,
                ip_address=actor.ip_address,
                status="pending",
            )
            db.add(blocklist_entry)

    logger.info(f"Threat response: {action} applied to {actor.ip_address} (score: {actor.threat_score})")

    # Send push notification for blocks
    if action in ("temp_block", "perm_block", "firewall_ban"):
        try:
            from app.services.push_service import push_service

            if action == "temp_block":
                duration = f"{temp_block_minutes} minutes" if temp_block_minutes else "1 hour"
            elif action == "perm_block":
                duration = "permanent"
            else:
                duration = "firewall ban"

            _send_push_notification_background(
                push_service.notify_ip_blocked(
                    ip=actor.ip_address,
                    reason=f"Threat score: {actor.threat_score}",
                    duration=duration,
                )
            )
        except Exception as e:
            logger.debug(f"Push notification skipped: {e}")


async def check_ip_blocked(db: AsyncSession, ip_address: str) -> tuple[bool, str | None]:
    """Check if an IP is currently blocked. Returns (is_blocked, reason)."""
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip_address))
    actor = result.scalar_one_or_none()

    if not actor:
        return False, None

    now = datetime.now(UTC)

    if actor.current_status == "perm_blocked":
        return True, "permanently blocked"
    elif actor.current_status == "firewall_banned":
        return True, "firewall banned"
    elif actor.current_status == "temp_blocked":
        if actor.temp_block_until and actor.temp_block_until > now:
            return True, f"temporarily blocked until {actor.temp_block_until.isoformat()}"
        else:
            # Block expired, reset to warned
            actor.current_status = "warned"
            actor.temp_block_until = None
            actor.updated_at = now
            await db.commit()
            return False, None

    return False, None
