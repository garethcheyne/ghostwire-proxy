"""Warnings that the sites are under attack, or that an attack is suspected.

Three alerts, each sent as a push notification (with the user's opt-outs applied) and fanned
out to the user's other channels (email, Slack, Telegram, webhooks) through dispatch_alert:

- **Under attack** (`under_attack`): threat events across all sites reach
  UNDER_ATTACK_EVENTS_PER_MINUTE in a minute. Announced at most once per UNDER_ATTACK_COOLDOWN.
- **Suspected attack: an AI agent** (`agent_detected`): an IP is first detected as an AI agent,
  and again when one is confirmed. At most once per IP per verdict a day.
- **Threat detected** (`threat_detected`): a high or critical WAF/honeypot event. Scanners
  produce thousands of these a day (7,035 on 2026-12-16 in production), so it is sent at most
  once per IP a day and at most once per THREAT_GLOBAL_GAP overall; the ones held back are
  counted into the next one ("and 12 more IPs since").

The once-only limits are claimed in Redis, so every API worker shares them; if Redis can't be
reached, an in-process fallback keeps the limits for this worker.

`attack_status()` answers the UI's banner: is there an attack, or a suspected one, right now.
"""

import logging
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis

logger = logging.getLogger(__name__)

UNDER_ATTACK_EVENTS_PER_MINUTE = 60
UNDER_ATTACK_COOLDOWN = timedelta(minutes=15)
THREAT_PER_IP_GAP = timedelta(hours=24)
THREAT_GLOBAL_GAP = timedelta(minutes=15)
AGENT_PER_IP_GAP = timedelta(hours=24)

# The banner: an attack counts as current for this long after its busiest minute, and an AI
# agent for this long after it was last seen.
ATTACK_RECENT = timedelta(minutes=5)
AGENT_RECENT = timedelta(minutes=30)

_KEY = "gwp:alert:"
_SUPPRESSED = _KEY + "threat:suppressed"

# Fallback when Redis is unreachable: key -> monotonic expiry.
_local_claims: dict[str, float] = {}
_local_suppressed = 0


async def claim(key: str, ttl: timedelta) -> bool:
    """True once per `ttl` for `key`, across every API worker (Redis SET NX)."""
    seconds = max(1, int(ttl.total_seconds()))
    try:
        client = await get_redis()
        return bool(await client.set(_KEY + key, "1", nx=True, ex=seconds))
    except Exception as e:  # Redis down: keep the limit for this worker at least
        logger.debug("attack_alerts.claim(%s) fell back to memory: %s", key, e)
        now = time.monotonic()
        if _local_claims.get(key, 0) > now:
            return False
        _local_claims[key] = now + seconds
        return True


async def _count_suppressed() -> None:
    global _local_suppressed
    try:
        client = await get_redis()
        await client.incr(_SUPPRESSED)
        await client.expire(_SUPPRESSED, int(THREAT_PER_IP_GAP.total_seconds()))
    except Exception:
        _local_suppressed += 1


async def _take_suppressed() -> int:
    global _local_suppressed
    try:
        client = await get_redis()
        value = await client.getdel(_SUPPRESSED)
        return int(value or 0)
    except Exception:
        taken, _local_suppressed = _local_suppressed, 0
        return taken


async def _send(
    alert_type: str,
    severity: str,
    title: str,
    body: str,
    push_type: str,
    data: dict,
    require_interaction: bool,
) -> dict:
    """Push to every subscribed device whose user hasn't switched `alert_type` off, then hand
    the alert to the users' other channels. Opens its own session: runs in the background."""
    from app.core.database import AsyncSessionLocal
    from app.services.alert_service import dispatch_alert, users_opted_out
    from app.services.push_service import push_service

    async with AsyncSessionLocal() as db:
        opted_out = await users_opted_out(db, alert_type)
        result = await push_service.notify_all(
            title=title,
            body=body,
            notification_type=push_type,
            data=data,
            actions=[{"action": "view", "title": "View"}],
            require_interaction=require_interaction,
            db=db,
            exclude_user_ids=opted_out,
            # Security alerts: delivered at once, even to a phone saving power.
            urgent=True,
        )
        try:
            await dispatch_alert(db, alert_type, severity, title, body, data=data, skip_push=True)
        except Exception as e:
            logger.warning("Alert channels for %s failed: %s", alert_type, e)
        return result


# ── Under attack ─────────────────────────────────────────────────────────────────────────────


async def _peak_minute(db: AsyncSession, since: datetime) -> tuple[int, datetime | None]:
    """The busiest minute of threat events since `since`: (events, minute)."""
    from app.models.waf import ThreatEvent

    minute = func.date_trunc("minute", ThreatEvent.timestamp)
    row = (
        await db.execute(
            select(func.count(ThreatEvent.id).label("n"), minute.label("m"))
            .where(ThreatEvent.timestamp >= since)
            .group_by(minute)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(1)
        )
    ).first()
    return (int(row.n), row.m) if row else (0, None)


async def _attack_sources(db: AsyncSession, since: datetime) -> tuple[str, list[str]]:
    """The most common category and the busiest source IPs since `since`."""
    from app.models.waf import ThreatEvent

    category = (
        await db.execute(
            select(ThreatEvent.category)
            .where(ThreatEvent.timestamp >= since)
            .group_by(ThreatEvent.category)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(1)
        )
    ).scalar() or "mixed"
    ips = (
        (
            await db.execute(
                select(ThreatEvent.client_ip)
                .where(ThreatEvent.timestamp >= since)
                .group_by(ThreatEvent.client_ip)
                .order_by(func.count(ThreatEvent.id).desc())
                .limit(5)
            )
        )
        .scalars()
        .all()
    )
    return category, list(ips)


async def check_under_attack(db: AsyncSession) -> dict | None:
    """After a threat event: announce an attack if the last minute reached the threshold.
    Returns what was announced (for logging and tests), or None."""
    since = datetime.now(UTC) - timedelta(minutes=1)
    from app.models.waf import ThreatEvent

    events = int(
        (await db.execute(select(func.count(ThreatEvent.id)).where(ThreatEvent.timestamp >= since))).scalar() or 0
    )
    if events < UNDER_ATTACK_EVENTS_PER_MINUTE:
        return None
    if not await claim("under_attack", UNDER_ATTACK_COOLDOWN):
        return None
    category, ips = await _attack_sources(db, since)
    logger.warning("Under attack: %s threat events/min, top category=%s, sources=%s", events, category, ips[:3])
    title = "Under attack"
    body = f"{events:,} threat events in the last minute, mostly {_category_text(category)}."
    if ips:
        body += f" Top source: {ips[0]}" + (f" and {len(ips) - 1} more." if len(ips) > 1 else ".")
    data = {
        "url": "/dashboard/threats",
        "events_per_minute": events,
        "attack_type": category,
        "source_ips": ips,
    }
    return {"alert": ("under_attack", "critical", title, body, "attack", data, True)}


# ── Threat detected (one IP) ─────────────────────────────────────────────────────────────────


async def check_threat(client_ip: str, category: str, severity: str, threat_id: str | None) -> dict | None:
    """After a high or critical threat event: a push for a new attacking IP, rate limited."""
    if severity not in ("high", "critical") or category == "ai_agent":
        # AI agents have their own alert (agent_detected).
        return None
    if not await claim(f"threat:ip:{client_ip}", THREAT_PER_IP_GAP):
        return None
    if not await claim("threat:global", THREAT_GLOBAL_GAP):
        await _count_suppressed()
        return None
    others = await _take_suppressed()
    title = f"Threat detected: {severity}"
    what = _category_text(category)
    body = f"{what[:1].upper()}{what[1:]} from {client_ip}."
    if others:
        body += f" And {others} more attacking IP{'s' if others != 1 else ''} since the last alert."
    data = {
        "url": "/dashboard/threats",
        "ip": client_ip,
        "threat_type": category,
        "severity": severity,
        "threat_id": threat_id,
        "also": others,
    }
    return {"alert": ("threat_detected", severity, title, body, "threat", data, severity == "critical")}


# ── AI agent ─────────────────────────────────────────────────────────────────────────────────


async def check_agent(
    *,
    client_ip: str,
    previous_verdict: str | None,
    verdict: str,
    score: int,
    host: str | None,
    country_code: str | None,
    allowlisted: bool,
    banned: str | None,
) -> dict | None:
    """After an AI-agent detection: warn when an IP is first seen, and when it is confirmed."""
    if previous_verdict is None:
        stage = verdict
    elif verdict == "confirmed" and previous_verdict != "confirmed":
        stage = "confirmed"
    else:
        return None
    if not await claim(f"agent:{client_ip}:{stage}", AGENT_PER_IP_GAP):
        return None
    confirmed = stage == "confirmed"
    title = "AI agent confirmed" if confirmed else "Suspected attack: AI agent"
    where = f" on {host}" if host else ""
    country = f" ({country_code})" if country_code else ""
    body = f"{client_ip}{country}{where}, score {score}."
    if banned:
        body += " Auto-banned." if banned != "firewall_ban" else " Auto-banned at your firewalls."
    elif allowlisted:
        body += " On your never-ban list (a test runner?)."
    data = {"url": "/dashboard/agent-detection", "ip": client_ip, "verdict": stage, "score": score, "host": host}
    severity = "critical" if confirmed else "high"
    return {"alert": ("agent_detected", severity, title, body, "agent", data, confirmed)}


async def send(decision: dict | None) -> None:
    """Send what a check_* function decided (nothing when it returned None)."""
    if not decision:
        return
    try:
        await _send(*decision["alert"])
    except Exception as e:
        logger.warning("Attack alert failed: %s", e)


def _category_text(category: str) -> str:
    return {
        "sqli": "SQL injection",
        "xss": "cross-site scripting",
        "rce": "remote code execution attempts",
        "lfi": "file inclusion attempts",
        "path_traversal": "path traversal",
        "scanner": "scanning",
        "honeypot": "honeypot hits",
        "rate_limit": "rate limit hits",
        "ai_agent": "AI agent activity",
        "origin_bypass": "requests that went around the CDN",
        "edge_probe": "probes blocked at Cloudflare",
        "mixed": "mixed attacks",
    }.get(category, category.replace("_", " "))


# ── The UI's banner ──────────────────────────────────────────────────────────────────────────


async def attack_status(db: AsyncSession) -> dict:
    """Is there an attack right now, or a suspected one? For the banner on every page.

    level "attack": some minute in the last ATTACK_RECENT reached the under-attack threshold.
    level "suspected": an AI agent was seen in the last AGENT_RECENT and isn't blocked.
    level "none": neither.
    """
    from app.models.agent_detection import AgentDetection
    from app.models.waf import ThreatActor
    from app.services.agent_detection_service import get_config, is_allowlisted

    allowlist = get_config().get("agentdef_allowlist")
    now = datetime.now(UTC)
    attack = None
    since = now - ATTACK_RECENT
    peak, minute = await _peak_minute(db, since)
    if peak >= UNDER_ATTACK_EVENTS_PER_MINUTE:
        category, ips = await _attack_sources(db, since)
        attack = {
            "peak_events_per_minute": peak,
            "peak_at": minute.isoformat().replace("+00:00", "Z") if minute else None,
            "category": category,
            "category_text": _category_text(category),
            "source_ips": ips,
        }

    rows = (
        await db.execute(
            select(
                AgentDetection.client_ip,
                AgentDetection.verdict,
                AgentDetection.score,
                AgentDetection.host,
                AgentDetection.country_code,
                AgentDetection.last_seen,
                ThreatActor.current_status,
                ThreatActor.temp_block_until,
            )
            .outerjoin(ThreatActor, ThreatActor.ip_address == AgentDetection.client_ip)
            .where(AgentDetection.last_seen >= now - AGENT_RECENT)
            .order_by(AgentDetection.verdict.asc(), AgentDetection.score.desc())
            .limit(20)
        )
    ).all()
    agents = []
    for r in rows:
        until = r.temp_block_until
        if until is not None and until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        blocked = r.current_status in ("perm_blocked", "firewall_banned") or (
            r.current_status == "temp_blocked" and (until is None or until > now)
        )
        if blocked:
            continue
        agents.append(
            {
                "ip": r.client_ip,
                "verdict": r.verdict,
                "score": r.score or 0,
                "host": r.host,
                "country_code": r.country_code,
                "last_seen": r.last_seen.isoformat().replace("+00:00", "Z") if r.last_seen else None,
                # The operator's own test runners: still shown, but said to be theirs.
                "allowlisted": is_allowlisted(r.client_ip, allowlist),
            }
        )

    level = "attack" if attack else "suspected" if agents else "none"
    return {"level": level, "attack": attack, "agents": agents[:5], "agent_count": len(agents)}
