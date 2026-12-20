"""Internal API endpoints for nginx/Lua and updater integration."""

import asyncio
import hmac
import logging
import os
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.database import get_db
from app.core.utils import generate_secure_token
from app.models.auth_wall import AuthWall
from app.models.traffic_log import TrafficLog
from app.schemas.auth_wall_session import (
    AuthWallConfigProvider,
    AuthWallConfigResponse,
    SessionValidateResponse,
)
from app.services.session_service import SessionService

logger = logging.getLogger(__name__)

# Internal auth token for updater service
# Generate a random token if not provided via environment
_env_token = os.environ.get("INTERNAL_AUTH_TOKEN", "")
if not _env_token:
    _env_token = generate_secure_token(48)
    logger.warning(
        "INTERNAL_AUTH_TOKEN not set in environment. Generated random token. "
        "For production, set INTERNAL_AUTH_TOKEN in your .env file."
    )
INTERNAL_AUTH_TOKEN = _env_token


def internal_token_ok(token: str | None) -> bool:
    """Constant-time check of an X-Internal-Auth value."""
    if not token or not INTERNAL_AUTH_TOKEN:
        return False
    return hmac.compare_digest(token.encode(), INTERNAL_AUTH_TOKEN.encode())


def verify_internal_auth(request: Request) -> None:
    """Shared dependency: reject requests missing or with bad X-Internal-Auth header.

    Used by all /api/internal/* endpoints that are called by the proxy (nginx/Lua)
    or other co-located services. Even though the API container is on the internal
    Docker network, the API port can be exposed to the host, so every internal route
    must require this token.
    """
    if not internal_token_ok(request.headers.get("X-Internal-Auth")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid internal auth token",
        )


# Every route here is for co-located services (the proxy's Lua, the updater, the
# admin UI's server side) and requires the internal token.
router = APIRouter(dependencies=[Depends(verify_internal_auth)])


class TrafficLogRequest(BaseModel):
    """Traffic log data from nginx Lua script."""

    timestamp: int  # Unix timestamp
    client_ip: str
    method: str
    uri: str
    query_string: str | None = None
    host: str
    user_agent: str | None = None
    referer: str | None = None
    status_code: int
    response_time_ms: float
    bytes_sent: int = 0
    bytes_received: int = 0
    upstream_addr: str | None = None
    # nginx's per-attempt lists ("502, 200" / "0.004, 0.120") when it retried
    upstream_status: str | None = None
    upstream_response_time: str | None = None
    ssl_protocol: str | None = None
    ssl_cipher: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    # Username from the host's auth wall session when the request was
    # authenticated, so traffic can be attributed to a person rather than an
    # address. NULL for anonymous/public requests.
    auth_user: str | None = None
    # Set by the Lua logger when the response was a websocket upgrade or an
    # SSE stream, so latency stats can exclude connection lifetime.
    upgrade: str | None = None
    content_type: str | None = None


@router.post("/traffic/log")
async def log_traffic(
    data: TrafficLogRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Receive traffic log from nginx Lua script."""

    # Find proxy host by domain (cached map; this runs once per proxied request)
    from app.services.host_lookup import host_id_for

    proxy_host_id = await host_id_for(db, data.host)

    if not proxy_host_id:
        # Unknown host, skip logging
        return {"status": "skipped", "reason": "unknown host"}

    # Which backend answered: nginx lists every server it tried, in order, and
    # the last one produced the response.
    from app.services.upstream_log import ADDR_MAX, match_upstream_server, parse_upstream
    from app.services.upstream_lookup import servers_for

    upstream = parse_upstream(data.upstream_addr, data.upstream_status, data.upstream_response_time)
    upstream_time = upstream.final_time_ms
    upstream_server_id = None
    if upstream.final_addr:
        # (id, host, port) per host, cached in memory: no query per request.
        servers = await servers_for(db, proxy_host_id)
        if servers:
            upstream_server_id = await match_upstream_server(upstream.final_addr, servers)

    # Classify the client once, at write time, so every later query and rollup
    # can filter on it without re-parsing user agents.
    from app.services.client_classifier import classify_bot, is_streaming_response

    is_bot, _bot_name = classify_bot(data.user_agent)
    is_streaming = is_streaming_response(
        status=data.status_code,
        upgrade_header=data.upgrade,
        content_type=data.content_type,
    )

    # Create traffic log entry
    log = TrafficLog(
        id=str(uuid.uuid4()),
        proxy_host_id=proxy_host_id,
        timestamp=datetime.fromtimestamp(data.timestamp, tz=UTC),
        client_ip=data.client_ip,
        request_method=data.method,
        request_uri=data.uri,
        query_string=data.query_string,
        status=data.status_code,
        response_time=int(data.response_time_ms),
        bytes_sent=data.bytes_sent,
        bytes_received=data.bytes_received,
        upstream_addr=data.upstream_addr[:ADDR_MAX] if data.upstream_addr else None,
        upstream_response_time=upstream_time,
        upstream_status=upstream.final.status if upstream.final else None,
        upstream_attempts=upstream.count or None,
        upstream_failover=upstream.failover if upstream.count else None,
        upstream_attempt_log=[a.as_dict() for a in upstream.attempts] if upstream.count > 1 else None,
        upstream_server_id=upstream_server_id,
        ssl_protocol=data.ssl_protocol,
        ssl_cipher=data.ssl_cipher,
        user_agent=data.user_agent,
        referer=data.referer,
        country_code=data.country_code,
        country_name=data.country_name,
        auth_user=data.auth_user,
        is_bot=is_bot,
        is_streaming=is_streaming,
    )

    db.add(log)
    # A log row doesn't need to wait for the disk flush: if the server crashed in the
    # next fraction of a second the last few rows would be lost, never corrupted. On a
    # busy disk that wait was 1-2.5 s per row (see _async_commit).
    await _async_commit(db)

    return {"status": "logged"}


async def _async_commit(db: AsyncSession) -> None:
    """Commit without waiting for the WAL flush (synchronous_commit off, this transaction
    only). For high-volume log writes; never for settings or anything an admin changed."""
    await db.execute(text("SET LOCAL synchronous_commit TO OFF"))
    await db.commit()


class ThreatLogRequest(BaseModel):
    """Threat event data from nginx WAF Lua script."""

    client_ip: str
    category: str
    severity: str
    pattern: str | None = None
    matched_payload: str | None = None
    request_method: str | None = None
    request_uri: str | None = None
    request_headers: dict | None = None
    user_agent: str | None = None
    host: str | None = None
    timestamp: int | None = None
    country_code: str | None = None
    country_name: str | None = None
    rule_id: str | None = None


@router.post("/threats/log")
async def log_threat(
    data: ThreatLogRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Receive threat event from nginx WAF Lua script."""

    import json

    from app.services.host_lookup import host_id_for
    from app.services.threat_service import record_threat_event

    # One row per blocked request during an attack: don't wait for the disk flush
    # (record_threat_event commits this same transaction; see _async_commit).
    await db.execute(text("SET LOCAL synchronous_commit TO OFF"))

    # Find proxy host by domain (cached map)
    proxy_host_id = await host_id_for(db, data.host)

    headers_json = json.dumps(data.request_headers) if data.request_headers else None

    await record_threat_event(
        db=db,
        client_ip=data.client_ip,
        category=data.category,
        severity=data.severity,
        action_taken="blocked",
        request_method=data.request_method,
        request_uri=data.request_uri,
        request_headers=headers_json,
        matched_payload=data.matched_payload,
        user_agent=data.user_agent,
        host=data.host,
        proxy_host_id=proxy_host_id,
        rule_id=data.rule_id,
        rule_name=data.pattern,
        country_code=data.country_code,
        country_name=data.country_name,
    )

    return {"status": "logged"}


# ============================================================================
# WAF / GeoIP / Blocklist Internal Endpoints (called by Lua)
# ============================================================================


@router.get("/waf/rules")
async def get_waf_rules(
    db: AsyncSession = Depends(get_db),
):
    """Return all enabled WAF rules for Lua to cache."""
    from app.models.waf import WafRule

    result = await db.execute(select(WafRule).where(WafRule.enabled == True, WafRule.is_lua == True))
    rules = result.scalars().all()

    return [
        {
            "id": r.id,
            "proxy_host_id": r.proxy_host_id,
            "name": r.name,
            "category": r.category,
            "pattern": r.pattern,
            "severity": r.severity,
            "action": r.action,
        }
        for r in rules
    ]


@router.get("/geoip/rules")
async def get_geoip_rules(
    db: AsyncSession = Depends(get_db),
):
    """Return all enabled GeoIP rules for Lua to cache."""
    from app.models.rate_limit import GeoipRule

    result = await db.execute(select(GeoipRule).where(GeoipRule.enabled == True))
    rules = result.scalars().all()

    import json

    return [
        {
            "id": r.id,
            "proxy_host_id": r.proxy_host_id,
            "name": r.name,
            "mode": r.mode,
            "countries": json.loads(r.countries) if isinstance(r.countries, str) else r.countries,
            "action": r.action,
        }
        for r in rules
    ]


@router.get("/trusted-ips")
async def get_trusted_ips(
    db: AsyncSession = Depends(get_db),
):
    """Return trusted IPs list for Lua to cache. These IPs bypass WAF, rate limiting, and traffic logging."""
    import json as _json

    from app.models.setting import Setting

    result = await db.execute(select(Setting).where(Setting.key == "trusted_ips"))
    setting = result.scalar_one_or_none()

    if not setting or not setting.value:
        return []

    try:
        return _json.loads(setting.value)
    except (ValueError, TypeError):
        return []


@router.get("/banned-asns")
async def get_banned_asns(
    db: AsyncSession = Depends(get_db),
):
    """Banned networks for Lua to cache: the AS numbers, and when the ASN database last
    changed (the proxy reopens it when that moves). agent_detect.access() enforces them."""
    from app.services.geoip_service import asn_db_version
    from app.services.network_ban import banned_asns

    return {"asns": await banned_asns(db), "db_version": asn_db_version()}


@router.get("/lan-gateways")
async def get_lan_gateways(
    db: AsyncSession = Depends(get_db),
):
    """LAN gateway addresses (IPs and CIDRs) for Lua to cache: NAT-loopback traffic from the
    router. It is logged (as internal) but skips the WAF, rate limiting and agent detection."""
    from app.services import lan_gateway

    return await lan_gateway.load(db)


@router.get("/analytics-config")
async def get_analytics_config(
    db: AsyncSession = Depends(get_db),
):
    """The Ghostwire Analytics monitoring config for the admin UI's server side (its telemetry, the
    /gw/ relay and the tracker tag), with the ingest key. null while monitoring is off."""
    from app.services import ghostwire_analytics

    config = ghostwire_analytics.active_config(await ghostwire_analytics.load(db))
    if config is None:
        return None
    return {
        "url": config["url"],
        "websiteId": config["website_id"],
        "ingestKey": config["ingest_key"],
        "traceSample": config["trace_sample"],
        "browser": config["browser"],
        "replay": config["replay"],
    }


@router.get("/blocked-ips")
async def get_blocked_ips(
    db: AsyncSession = Depends(get_db),
):
    """Return all currently blocked IPs for Lua to cache."""
    from datetime import datetime

    from app.models.waf import ThreatActor

    now = datetime.now(UTC)

    result = await db.execute(
        select(ThreatActor).where(ThreatActor.current_status.in_(["temp_blocked", "perm_blocked", "firewall_banned"]))
    )
    actors = result.scalars().all()

    blocked = []
    for actor in actors:
        # Skip expired temp blocks
        if actor.current_status == "temp_blocked" and actor.temp_block_until and actor.temp_block_until < now:
            continue
        blocked.append(
            {
                "ip": actor.ip_address,
                "status": actor.current_status,
                "until": actor.temp_block_until.isoformat() if actor.temp_block_until else None,
            }
        )

    return blocked


# ============================================================================
# Honeypot Internal Endpoints (called by Lua)
# ============================================================================


@router.get("/honeypot/traps")
async def get_honeypot_traps(
    db: AsyncSession = Depends(get_db),
):
    """Return all enabled honeypot traps for Lua to cache."""
    from app.models.honeypot import HoneypotTrap

    result = await db.execute(select(HoneypotTrap).where(HoneypotTrap.enabled == True))
    traps = result.scalars().all()

    return [
        {
            "id": t.id,
            "path": t.path,
            "name": t.name,
            "trap_type": t.trap_type,
            "response_code": t.response_code,
            "response_body": t.response_body,
            "severity": t.severity,
            "auto_block": t.auto_block,
            "proxy_host_id": t.proxy_host_id,
        }
        for t in traps
    ]


class HoneypotHitRequest(BaseModel):
    """Honeypot hit data from nginx Lua script."""

    trap_id: str
    trap_path: str
    client_ip: str
    request_method: str | None = None
    request_uri: str | None = None
    request_headers: dict | None = None
    request_body: str | None = None
    user_agent: str | None = None
    host: str | None = None
    referer: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    auto_block: bool = True
    severity: str = "high"


@router.post("/honeypot/hit")
async def log_honeypot_hit(
    data: HoneypotHitRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Receive a honeypot trap hit from nginx Lua and process it."""
    import json as _json

    from app.models.honeypot import HoneypotHit, HoneypotTrap
    from app.services.threat_service import record_threat_event

    action = "logged"

    # A hit is a log row: don't wait for the WAL flush, including for the commit
    # record_threat_event makes part-way through (see _async_commit).
    await db.execute(text("SET LOCAL synchronous_commit TO OFF"))

    # Record the hit
    hit = HoneypotHit(
        trap_id=data.trap_id,
        trap_path=data.trap_path,
        client_ip=data.client_ip,
        request_method=data.request_method,
        request_uri=data.request_uri,
        request_headers=_json.dumps(data.request_headers) if data.request_headers else None,
        request_body=data.request_body[:2000] if data.request_body else None,
        user_agent=data.user_agent,
        host=data.host,
        referer=data.referer,
        country_code=data.country_code,
        country_name=data.country_name,
        action_taken=action,
    )
    db.add(hit)

    # Increment trap hit count
    result = await db.execute(select(HoneypotTrap).where(HoneypotTrap.id == data.trap_id))
    trap = result.scalar_one_or_none()
    if trap:
        trap.hit_count = (trap.hit_count or 0) + 1

    # Record as threat event (feeds into threat scoring + auto-escalation)
    headers_json = _json.dumps(data.request_headers) if data.request_headers else None
    await record_threat_event(
        db=db,
        client_ip=data.client_ip,
        category="honeypot",
        severity=data.severity,
        action_taken="blocked" if data.auto_block else "logged",
        request_method=data.request_method,
        request_uri=data.request_uri,
        request_headers=headers_json,
        matched_payload=f"Honeypot trap: {data.trap_path}",
        user_agent=data.user_agent,
        host=data.host,
        rule_id=data.trap_id,
        rule_name=f"Honeypot: {data.trap_path}",
        country_code=data.country_code,
        country_name=data.country_name,
    )

    # Update hit action
    if data.auto_block:
        hit.action_taken = "blocked"
        action = "blocked"

    await _async_commit(db)

    # Enrich the IP (ip-api, reverse DNS, AbuseIPDB: up to ~10 s) after the hit is
    # saved, on its own session, so the Lua caller never waits on it.
    _spawn_enrichment(data.client_ip)

    return {"status": action, "ip": data.client_ip}


# Background enrichment tasks: held here so they aren't garbage-collected mid-run,
# and the IPs in flight, so a burst of hits from one address enriches it once.
_background_tasks: set[asyncio.Task] = set()
_enriching_ips: set[str] = set()


def _spawn_enrichment(ip: str | None) -> None:
    if not ip or ip in _enriching_ips:
        return
    _enriching_ips.add(ip)
    task = asyncio.create_task(_enrich_in_background(ip))
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


async def _enrich_in_background(ip: str) -> None:
    """Enrich ``ip`` on a fresh session. Logs failures; never raises."""
    try:
        from app.core.database import AsyncSessionLocal
        from app.models.setting import Setting
        from app.services.enrichment_service import enrich_ip

        async with AsyncSessionLocal() as session:
            setting = (
                await session.execute(select(Setting).where(Setting.key == "abuseipdb_api_key"))
            ).scalar_one_or_none()
            abuseipdb_key = setting.value if setting and setting.value else None
            await enrich_ip(session, ip, abuseipdb_key=abuseipdb_key)
    except Exception as e:
        logger.warning("IP enrichment failed for %s: %s", ip, e)
    finally:
        _enriching_ips.discard(ip)


# ============================================================================
# Agent-detection Internal Endpoints (called by Lua)
# ============================================================================


@router.get("/agent-detect/config")
async def get_agent_detect_config(
    db: AsyncSession = Depends(get_db),
):
    """Detection settings + the honeytokens to watch for, for the Lua detector to cache.

    `config` carries the agentdef_* values (detection on/off, active deception, tarpit,
    thresholds); `honeytokens` is the set of unused planted secrets whose replay confirms
    an agent.
    """
    from app.services import agent_detection_service

    config = agent_detection_service.get_config()
    tokens = await agent_detection_service.active_honeytokens(db)
    return {"config": config, "honeytokens": tokens}


class AgentDetectEventRequest(BaseModel):
    """A detection the Lua detector decided was worth recording (verdict >= suspected)."""

    client_ip: str
    verdict: str  # suspected | confirmed
    score: int
    reasons: list[str] = []
    request_count: int = 0
    status_4xx_count: int = 0
    distinct_paths: int = 0
    ua_families: list[str] = []
    request_method: str | None = None
    request_uri: str | None = None
    query_string: str | None = None
    request_headers: dict | None = None
    request_body: str | None = None
    user_agent: str | None = None
    host: str | None = None
    referer: str | None = None
    country_code: str | None = None
    country_name: str | None = None
    # Honeytokens embedded in the deception response served for this request, if any.
    served_honeytokens: list[dict] = []
    # A planted honeytoken replayed in this request, if the Lua matched one.
    used_honeytoken: str | None = None
    active_deception_applied: bool = False


@router.post("/agent-detect/event")
async def log_agent_detect_event(
    data: AgentDetectEventRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """Record a detection, plus any honeytokens served or replayed, and mirror it as a threat event."""
    from app.services import agent_detection_service
    from app.services.threat_service import record_threat_event

    if data.verdict not in ("suspected", "confirmed"):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Unknown verdict")

    # A replayed honeytoken is near-proof: mark it and force the strongest verdict.
    if data.used_honeytoken:
        await agent_detection_service.mark_honeytoken_used(
            db,
            token=data.used_honeytoken,
            used_from_ip=data.client_ip,
            used_request_uri=data.request_uri,
        )

    if data.served_honeytokens:
        await agent_detection_service.register_honeytokens(
            db,
            tokens=data.served_honeytokens,
            served_to_ip=data.client_ip,
            host=data.host,
        )

    # The verdict before this event, so a new agent or a newly confirmed one can be announced.
    from app.models.agent_detection import AgentDetection

    previous_verdict = (
        await db.execute(select(AgentDetection.verdict).where(AgentDetection.client_ip == data.client_ip))
    ).scalar_one_or_none()

    profile = await agent_detection_service.record_detection(
        db,
        client_ip=data.client_ip,
        verdict=data.verdict,
        score=data.score,
        reasons=data.reasons,
        request_count=data.request_count,
        status_4xx_count=data.status_4xx_count,
        distinct_paths=data.distinct_paths,
        ua_families=data.ua_families,
        request_method=data.request_method,
        request_uri=data.request_uri,
        query_string=data.query_string,
        request_headers=data.request_headers,
        request_body=data.request_body,
        user_agent=data.user_agent,
        host=data.host,
        country_code=data.country_code,
        country_name=data.country_name,
        active_deception_applied=data.active_deception_applied,
    )

    # Mirror into the threat feed so agent detections show up alongside WAF/honeypot
    # events and feed the shared threat-actor scoring.
    import json as _json

    await record_threat_event(
        db=db,
        client_ip=data.client_ip,
        category="ai_agent",
        severity="critical" if data.verdict == "confirmed" else "high",
        action_taken="deceived" if data.active_deception_applied else "logged",
        request_method=data.request_method,
        request_uri=data.request_uri,
        request_headers=_json.dumps(data.request_headers) if data.request_headers else None,
        matched_payload=f"AI agent ({data.verdict}, score {data.score}): {', '.join(data.reasons)}",
        user_agent=data.user_agent,
        host=data.host,
        country_code=data.country_code,
        country_name=data.country_name,
    )

    # Auto-ban (off unless switched on): after the threat event, so the IP's threat actor
    # exists for the ban to land on. The proxy picks the ban up on its next blocklist load.
    banned = await agent_detection_service.maybe_autoban(db, data.client_ip)

    # Warn the operator: a new AI agent, or one just confirmed (push + their other channels).
    try:
        from app.services import attack_alerts
        from app.services.threat_service import _send_push_notification_background

        cfg = agent_detection_service.get_config()
        decision = await attack_alerts.check_agent(
            client_ip=data.client_ip,
            previous_verdict=previous_verdict,
            verdict=profile.verdict,
            score=profile.score or 0,
            host=data.host,
            country_code=data.country_code,
            allowlisted=agent_detection_service.is_allowlisted(data.client_ip, cfg.get("agentdef_allowlist")),
            banned=banned,
        )
        _send_push_notification_background(attack_alerts.send(decision))
    except Exception as e:
        logger.debug("AI agent alert skipped: %s", e)

    return {"status": "recorded", "verdict": data.verdict, "ip": data.client_ip, "banned": banned}


@router.get("/rate-limits")
async def get_rate_limit_rules(
    db: AsyncSession = Depends(get_db),
):
    """Return all enabled rate limit rules for Lua to cache."""
    from app.models.rate_limit import RateLimitRule

    result = await db.execute(select(RateLimitRule).where(RateLimitRule.enabled == True))
    rules = result.scalars().all()

    return [
        {
            "id": r.id,
            "proxy_host_id": r.proxy_host_id,
            "name": r.name,
            "requests_per_second": r.requests_per_second,
            "requests_per_minute": r.requests_per_minute,
            "requests_per_hour": r.requests_per_hour,
            "burst_size": r.burst_size,
            "action": r.action,
        }
        for r in rules
    ]


# ============================================================================
# Auth Wall Internal Endpoints (called by Lua)
# ============================================================================


class SessionValidateRequestBody(BaseModel):
    """Request body for session validation."""

    session_id: str
    auth_wall_id: str
    signature: str


@router.post("/auth-wall/validate-session", response_model=SessionValidateResponse)
async def validate_session(
    data: SessionValidateRequestBody,
    db: AsyncSession = Depends(get_db),
):
    """
    Validate a session for Lua auth_wall.lua.
    Called on every request to protected hosts.
    """
    session_service = SessionService(db)

    # Verify cookie signature
    cookie_value = f"{data.session_id}.{data.signature}"
    verified_session_id = session_service.verify_session_cookie(cookie_value)

    if not verified_session_id:
        return SessionValidateResponse(valid=False)

    # Validate session in database
    session = await session_service.validate_session(
        session_id=verified_session_id,
        auth_wall_id=data.auth_wall_id,
    )

    if not session:
        return SessionValidateResponse(valid=False)

    # Return session info for Lua to set headers
    return SessionValidateResponse(
        valid=True,
        session_id=session.id,
        auth_wall_id=session.auth_wall_id,
        user_type=session.user_type,
        user_id=session.user_id,
        username=session.username,
        email=session.email,
        display_name=session.display_name,
        expires_at=int(session.expires_at.timestamp()),
    )


@router.get("/auth-wall/{auth_wall_id}/config", response_model=AuthWallConfigResponse)
async def get_auth_wall_config(
    auth_wall_id: str,
    db: AsyncSession = Depends(get_db),
):
    """
    Get auth wall configuration for Lua.
    Cached by Lua for 60 seconds.
    """
    result = await db.execute(
        select(AuthWall)
        .options(
            selectinload(AuthWall.auth_providers),
            selectinload(AuthWall.local_users),
            selectinload(AuthWall.ldap_configs),
        )
        .where(AuthWall.id == auth_wall_id)
    )
    auth_wall = result.scalar_one_or_none()

    if not auth_wall:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Auth wall not found",
        )

    # Build provider list
    providers = [
        AuthWallConfigProvider(
            id=p.id,
            name=p.name,
            provider_type=p.provider_type,
            enabled=p.enabled,
        )
        for p in auth_wall.auth_providers
        if p.enabled
    ]

    return AuthWallConfigResponse(
        id=auth_wall.id,
        name=auth_wall.name,
        auth_type=auth_wall.auth_type,
        session_timeout=auth_wall.session_timeout,
        providers=providers,
        has_local_users=any(u.is_active for u in auth_wall.local_users),
        has_ldap=any(c.enabled for c in auth_wall.ldap_configs),
    )


class SessionActivityRequest(BaseModel):
    """Request to update session activity."""

    session_id: str


@router.post("/auth-wall/update-activity")
async def update_session_activity(
    data: SessionActivityRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Update session last_activity_at.
    Called by Lua periodically (debounced).
    """
    session_service = SessionService(db)
    success = await session_service.update_activity(data.session_id)
    return {"updated": success}


# ============================================================================
# Push Notification Endpoint (called by updater sidecar)
# ============================================================================


class PushNotificationRequest(BaseModel):
    """Request to send push notification from updater."""

    title: str
    body: str
    notification_type: str = "general"
    data: dict | None = None


@router.post("/push/send")
async def send_push_notification(
    data: PushNotificationRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    """
    Send push notification to all users.
    Called by updater sidecar for update status notifications.
    """

    try:
        from app.services.push_service import push_service

        result = await push_service.notify_all(
            title=data.title,
            body=data.body,
            notification_type=data.notification_type,
            data=data.data,
            db=db,
        )
        return {"status": "sent", **result}
    except Exception as e:
        return {"status": "error", "error": str(e)}


# ── CVE mitigations (cve/README.md) ──────────────────────────────────────────────────────────────
# The upgrade script reads which are on before it evaluates cve/, and turns them on or off by name.


class CveMitigationUpdate(BaseModel):
    active: bool
    cves: list[str] = []


@router.get("/cve/mitigations")
async def list_cve_mitigations(db: AsyncSession = Depends(get_db)):
    """The mitigations this API knows, and which are on."""
    from app.services import cve_mitigation_service

    active = await cve_mitigation_service.active_mitigations(db)
    return {"active": sorted(active), "available": cve_mitigation_service.MITIGATIONS}


@router.put("/cve/mitigations/{name}")
async def set_cve_mitigation(name: str, data: CveMitigationUpdate, db: AsyncSession = Depends(get_db)):
    """Turn a mitigation on or off and apply it to nginx (nothing is saved unless nginx takes it)."""
    from app.services import cve_mitigation_service

    if name not in cve_mitigation_service.MITIGATIONS:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Unknown mitigation {name!r}")
    ok, message = await cve_mitigation_service.set_mitigation(db, name, data.active, data.cves)
    if not ok:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=message)
    return {"name": name, "active": data.active, "message": message}
