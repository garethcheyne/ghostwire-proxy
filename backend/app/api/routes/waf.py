"""WAF rules and threat management API routes."""

import ipaddress
import logging
from datetime import UTC, datetime, timedelta

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import and_, case, func, select
from sqlalchemy import delete as sa_delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_admin_user, get_current_user
from app.core.cache import cache_delete_prefix, cached_json
from app.core.database import get_db
from app.core.utils import get_client_ip
from app.models.audit_log import AuditLog
from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.models.user import User
from app.models.waf import ThreatActor, ThreatEvent, ThreatThreshold, WafRule, WafRuleSet
from app.schemas.waf import (
    ThreatActorResponse,
    ThreatActorUpdate,
    ThreatEventResponse,
    ThreatStatsResponse,
    ThreatThresholdCreate,
    ThreatThresholdResponse,
    ThreatThresholdUpdate,
    WafRuleCreate,
    WafRuleResponse,
    WafRuleSetCreate,
    WafRuleSetResponse,
    WafRuleUpdate,
)

logger = logging.getLogger(__name__)

router = APIRouter()

NGINX_RELOAD_URL = "http://ghostwire-proxy-nginx/reload-rules"


async def _notify_nginx_reload():
    """Tell nginx to reload its rules cache immediately."""
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            await client.get(NGINX_RELOAD_URL, headers={"Host": "localhost"})
    except Exception as e:
        logger.warning("Could not notify nginx to reload rules: %s", e)
    # Any rule-mutating call path triggers a reload, so use this hook to also
    # invalidate the cached rules/events lists.
    await cache_delete_prefix("waf_rules:")
    await cache_delete_prefix("waf_events:")


# ── WAF Rule Sets ──────────────────────────────────────────────


@router.get("/rules/sets", response_model=list[WafRuleSetResponse])
async def list_rule_sets(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WafRuleSet).order_by(WafRuleSet.name))
    return result.scalars().all()


@router.post("/rules/sets", response_model=WafRuleSetResponse, status_code=status.HTTP_201_CREATED)
async def create_rule_set(
    data: WafRuleSetCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    rule_set = WafRuleSet(**data.model_dump())
    db.add(rule_set)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="waf_rule_set_created",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Created WAF rule set: {data.name}",
        )
    )
    await db.commit()
    await db.refresh(rule_set)
    return rule_set


# ── WAF Rules ──────────────────────────────────────────────────


@router.get("/rules", response_model=list[WafRuleResponse])
async def list_rules(
    category: str | None = None,
    enabled: bool | None = None,
    proxy_host_id: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    cache_key = f"waf_rules:list:{category}:{enabled}:{proxy_host_id}:{skip}:{limit}"

    async def _compute():
        query = select(WafRule).order_by(WafRule.category, WafRule.name)
        if category:
            query = query.where(WafRule.category == category)
        if enabled is not None:
            query = query.where(WafRule.enabled == enabled)
        if proxy_host_id:
            query = query.where(WafRule.proxy_host_id == proxy_host_id)
        query = query.offset(skip).limit(limit)
        result = await db.execute(query)
        return [
            WafRuleResponse.model_validate(r, from_attributes=True).model_dump(mode="json")
            for r in result.scalars().all()
        ]

    return await cached_json(cache_key, ttl=30, producer=_compute)


@router.post("/rules", response_model=WafRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_rule(
    data: WafRuleCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    rule = WafRule(**data.model_dump())
    db.add(rule)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="waf_rule_created",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Created WAF rule: {data.name} ({data.category})",
        )
    )
    await db.commit()
    await db.refresh(rule)
    await cache_delete_prefix("waf_rules:")
    return rule


@router.get("/rules/{rule_id}", response_model=WafRuleResponse)
async def get_rule(
    rule_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WafRule).where(WafRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    return rule


@router.put("/rules/{rule_id}", response_model=WafRuleResponse)
async def update_rule(
    rule_id: str,
    data: WafRuleUpdate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WafRule).where(WafRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")

    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(rule, field, value)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="waf_rule_updated",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Updated WAF rule: {rule.name}",
        )
    )
    await db.commit()
    await db.refresh(rule)
    await cache_delete_prefix("waf_rules:")
    return rule


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(WafRule).where(WafRule.id == rule_id))
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="waf_rule_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Deleted WAF rule: {rule.name}",
        )
    )
    await db.delete(rule)
    await db.commit()
    await cache_delete_prefix("waf_rules:")


# ── Threat Events ──────────────────────────────────────────────


@router.get("/events", response_model=list[ThreatEventResponse])
async def list_threat_events(
    category: str | None = None,
    severity: str | None = None,
    client_ip: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    cache_key = f"waf_events:list:{category}:{severity}:{client_ip}:{skip}:{limit}"

    async def _compute():
        query = select(ThreatEvent).order_by(ThreatEvent.timestamp.desc())
        if category:
            query = query.where(ThreatEvent.category == category)
        if severity:
            query = query.where(ThreatEvent.severity == severity)
        if client_ip:
            query = query.where(ThreatEvent.client_ip == client_ip)
        query = query.offset(skip).limit(limit)
        result = await db.execute(query)
        return [
            ThreatEventResponse.model_validate(e, from_attributes=True).model_dump(mode="json")
            for e in result.scalars().all()
        ]

    return await cached_json(cache_key, ttl=15, producer=_compute)


@router.delete("/events/{event_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_threat_event(
    event_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete a single threat event."""
    result = await db.execute(select(ThreatEvent).where(ThreatEvent.id == event_id))
    event = result.scalar_one_or_none()
    if not event:
        raise HTTPException(status_code=404, detail="Threat event not found")

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_event_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Deleted threat event {event_id} (IP: {event.client_ip})",
        )
    )
    await db.delete(event)
    await db.commit()
    await cache_delete_prefix("waf_events:")


@router.delete("/events", status_code=status.HTTP_200_OK)
async def purge_threat_events(
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Purge all threat events."""
    count_result = await db.execute(select(func.count(ThreatEvent.id)))
    count = count_result.scalar() or 0

    await db.execute(sa_delete(ThreatEvent))

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_events_purged",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Purged all threat events ({count} records)",
        )
    )
    await db.commit()
    await cache_delete_prefix("waf_events:")
    return {"status": "ok", "deleted": count}


@router.get("/threats/geo")
async def get_threat_geo_data(
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get threat events grouped by country for map visualization."""
    result = await db.execute(
        select(
            ThreatActor.country_code,
            ThreatActor.country_name,
            func.sum(ThreatActor.total_events).label("count"),
        )
        .where(ThreatActor.country_code.isnot(None))
        .group_by(ThreatActor.country_code, ThreatActor.country_name)
        .order_by(func.sum(ThreatActor.total_events).desc())
    )
    return [{"country_code": row[0], "country_name": row[1] or row[0], "count": row[2]} for row in result.all()]


@router.get("/threats/by-host")
async def get_threats_by_host(
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get threat events grouped by host with category breakdown."""
    since = datetime.now(UTC) - timedelta(days=days)

    # One GROUP BY (host, category); host totals and the top 15 hosts are summed here.
    rows = (
        await db.execute(
            select(
                ThreatEvent.host,
                ThreatEvent.category,
                func.count(ThreatEvent.id).label("count"),
            )
            .where(and_(ThreatEvent.host.isnot(None), ThreatEvent.timestamp >= since))
            .group_by(ThreatEvent.host, ThreatEvent.category)
        )
    ).all()

    per_host: dict[str, list[tuple[str | None, int]]] = {}
    for host, category, count in rows:
        per_host.setdefault(host, []).append((category, count))
    totals = sorted(((sum(c for _, c in cats), host) for host, cats in per_host.items()), key=lambda t: -t[0])

    result = []
    for total, host in totals[:15]:
        cats = sorted(per_host[host], key=lambda t: -t[1])
        result.append(
            {
                "host": host,
                "total": total,
                "categories": dict(cats),
            }
        )

    return result


@router.get("/stats", response_model=ThreatStatsResponse)
async def get_threat_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Threat stats (cached for 30s)."""

    async def _compute() -> ThreatStatsResponse:
        now = datetime.now(UTC)
        today_start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week_start = today_start - timedelta(days=today_start.weekday())

        # Single aggregate query for all event counts.
        ev_row = (
            await db.execute(
                select(
                    func.count(ThreatEvent.id).label("total"),
                    func.count(case((ThreatEvent.timestamp >= today_start, 1))).label("today"),
                    func.count(case((ThreatEvent.timestamp >= week_start, 1))).label("week"),
                )
            )
        ).one()

        # Single aggregate query for actor counts.
        actor_row = (
            await db.execute(
                select(
                    func.count(ThreatActor.id).label("total"),
                    func.count(
                        case(
                            (
                                ThreatActor.current_status.in_(['temp_blocked', 'perm_blocked', 'firewall_banned']),
                                1,
                            )
                        )
                    ).label("blocked"),
                )
            )
        ).one()

        # Top categories
        cat_result = await db.execute(
            select(ThreatEvent.category, func.count(ThreatEvent.id).label('count'))
            .group_by(ThreatEvent.category)
            .order_by(func.count(ThreatEvent.id).desc())
            .limit(10)
        )
        top_categories = [{"category": r.category, "count": r.count} for r in cat_result.all()]

        # Top actors
        actor_result = await db.execute(select(ThreatActor).order_by(ThreatActor.threat_score.desc()).limit(10))
        top_actors = [
            {"ip": a.ip_address, "score": a.threat_score, "events": a.total_events, "status": a.current_status}
            for a in actor_result.scalars().all()
        ]

        # Severity breakdown
        sev_result = await db.execute(
            select(ThreatEvent.severity, func.count(ThreatEvent.id).label('count')).group_by(ThreatEvent.severity)
        )
        severity_breakdown = {r.severity: r.count for r in sev_result.all()}

        return ThreatStatsResponse(
            total_events=ev_row.total or 0,
            events_today=ev_row.today or 0,
            events_this_week=ev_row.week or 0,
            total_actors=actor_row.total or 0,
            blocked_actors=actor_row.blocked or 0,
            top_categories=top_categories,
            top_actors=top_actors,
            severity_breakdown=severity_breakdown,
        )

    payload = await cached_json("waf:stats", ttl=30, producer=_compute)
    return ThreatStatsResponse(**payload) if isinstance(payload, dict) else payload


# ── Threat Actors ──────────────────────────────────────────────


@router.get("/actors", response_model=list[ThreatActorResponse])
async def list_threat_actors(
    status_filter: str | None = Query(None, alias="status"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    query = select(ThreatActor).order_by(ThreatActor.threat_score.desc())
    if status_filter:
        query = query.where(ThreatActor.current_status == status_filter)
    query = query.offset(skip).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()


def _valid_ip(ip: str) -> str:
    """The address in its canonical form, or 422."""
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=f"{ip!r} isn't an IP address"
        ) from None


async def _why_not_blockable(db: AsyncSession, ip: str) -> tuple[bool, bool, str | None]:
    """(is LAN gateway, is trusted, reason it can't be blocked or None)."""
    from app.services import lan_gateway
    from app.services.abuseipdb_report_service import _get_trusted_networks, _is_trusted

    gateway = lan_gateway.covers(await lan_gateway.load(db), ip)
    trusted = _is_trusted(ip, await _get_trusted_networks(db))
    if gateway:
        return (
            gateway,
            trusted,
            f"{ip} is the LAN gateway: blocking it would cut off every LAN device that uses a public hostname.",
        )
    if trusted:
        return gateway, trusted, f"{ip} is a trusted IP; take it off the trusted list first."
    return gateway, trusted, None


@router.get("/attack-status")
async def get_attack_status(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Is there an attack right now, or a suspected one (an AI agent)? For the banner on every
    page, which asks every 30 seconds; cached for 10 so many open tabs cost one query."""
    from app.services.attack_alerts import attack_status

    return await cached_json("waf:attack-status", 10, lambda: attack_status(db))


BLOCKED_LIST_CAP = 10_000


@router.get("/blocked-ips")
async def list_blocked_ips(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Every IP blocked right now, for the UI to mark blocked addresses wherever they appear.

    One small list the browser fetches once and matches locally, instead of a status request per
    row. Expired temporary blocks are left out: they no longer block anything.
    """
    now = datetime.now(UTC)
    rows = (
        await db.execute(
            select(ThreatActor.ip_address, ThreatActor.current_status, ThreatActor.temp_block_until)
            .where(ThreatActor.current_status.in_(["temp_blocked", "perm_blocked", "firewall_banned"]))
            .limit(BLOCKED_LIST_CAP)
        )
    ).all()
    blocked = []
    for ip, current, until in rows:
        if until is not None and until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        if current == "temp_blocked":
            if until is not None and until <= now:
                continue
        else:
            until = None
        blocked.append(
            {
                "ip": ip,
                "status": current,
                "until": until.isoformat().replace("+00:00", "Z") if until else None,
            }
        )
    return blocked


@router.get("/actors/{ip}/status")
async def get_threat_actor_status(
    ip: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """What the IP card needs: the IP's block status and which actions apply to it."""
    from app.services.firewall_service import is_bannable

    ip = _valid_ip(ip)
    actor = (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))).scalar_one_or_none()
    gateway, trusted, reason = await _why_not_blockable(db, ip)
    current, until, score = "monitored", None, 0
    if actor is not None:
        current, until, score = actor.current_status or "monitored", actor.temp_block_until, actor.threat_score or 0
        if current == "temp_blocked" and until is not None:
            if until.tzinfo is None:
                until = until.replace(tzinfo=UTC)
            if until <= datetime.now(UTC):
                # An expired temporary block no longer blocks anything.
                current, until = "monitored", None
        if current != "temp_blocked":
            until = None
    return {
        "ip": ip,
        "known": actor is not None,
        "current_status": current,
        "temp_block_until": until.isoformat().replace("+00:00", "Z") if until else None,
        "threat_score": score,
        "is_private": not ipaddress.ip_address(ip).is_global,
        "is_lan_gateway": gateway,
        "is_trusted": trusted,
        "can_block": reason is None,
        "can_firewall_ban": reason is None and is_bannable(ip),
        "reason_cannot_block": reason,
    }


@router.get("/actors/{ip}", response_model=ThreatActorResponse)
async def get_threat_actor(
    ip: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")
    return actor


@router.put("/actors/{ip}", response_model=ThreatActorResponse)
async def update_threat_actor(
    ip: str,
    data: ThreatActorUpdate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")

    import json as _json

    for field, value in data.model_dump(exclude_unset=True).items():
        if field == "tags":
            setattr(actor, field, _json.dumps(value) if value is not None else None)
        else:
            setattr(actor, field, value)
    actor.updated_at = datetime.now(UTC)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actor_updated",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Updated threat actor: {ip}",
        )
    )
    await db.commit()
    await db.refresh(actor)
    return actor


@router.delete("/actors/{ip}")
async def delete_threat_actor(
    ip: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")

    actor_id = actor.id
    # Delete associated firewall blocklist entries and threat events
    from app.models.firewall import FirewallBlocklist

    await db.execute(sa_delete(FirewallBlocklist).where(FirewallBlocklist.threat_actor_id == actor_id))
    await db.execute(sa_delete(ThreatEvent).where(ThreatEvent.client_ip == ip))
    await db.delete(actor)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actor_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Deleted threat actor: {ip}",
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {"status": "deleted", "ip": ip}


@router.post("/actors/bulk-firewall-ban")
async def bulk_firewall_ban(
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Push multiple IPs to all enabled firewall connectors in one operation."""
    body = await request.json()
    ips: list[str] = body.get("ips", [])
    if not ips:
        raise HTTPException(status_code=400, detail="No IPs provided")
    if len(ips) > 500:
        raise HTTPException(status_code=400, detail="Maximum 500 IPs per request")
    from app.services.firewall_service import is_bannable

    refused = [ip for ip in ips if not is_bannable(ip)]
    if refused:
        raise HTTPException(
            status_code=400,
            detail=f"Only public addresses can be firewall banned; refused: {', '.join(refused[:10])}",
        )

    conn_result = await db.execute(select(FirewallConnector).where(FirewallConnector.enabled == True))
    connectors = conn_result.scalars().all()
    if not connectors:
        raise HTTPException(status_code=400, detail="No enabled firewall connectors configured")

    from app.services.firewall_service import get_connector as get_fw_connector

    now = datetime.now(UTC)
    results = []
    total_pushed = 0
    total_errors = []

    for ip in ips:
        result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
        actor = result.scalar_one_or_none()
        if not actor:
            actor = ThreatActor(
                ip_address=ip,
                current_status="firewall_banned",
                firewall_banned_at=now,
                perm_blocked_at=now,
                first_seen=now,
                last_seen=now,
            )
            db.add(actor)
            await db.flush()
        else:
            actor.current_status = "firewall_banned"
            actor.firewall_banned_at = now
            if not actor.perm_blocked_at:
                actor.perm_blocked_at = now
            actor.updated_at = now

        pushed = 0
        ip_errors = []
        for connector in connectors:
            existing = await db.execute(
                select(FirewallBlocklist).where(
                    FirewallBlocklist.ip_address == ip,
                    FirewallBlocklist.connector_id == connector.id,
                    FirewallBlocklist.status == "pushed",
                )
            )
            if existing.scalar_one_or_none():
                pushed += 1
                continue

            entry = FirewallBlocklist(
                threat_actor_id=actor.id,
                ip_address=ip,
                connector_id=connector.id,
                status="pending",
            )
            db.add(entry)
            await db.flush()

            try:
                instance = get_fw_connector(connector)
                success, error_msg = await instance.add_to_blocklist(ip, "Ghostwire bulk firewall ban")
                if success:
                    entry.status = "pushed"
                    entry.pushed_at = now
                    pushed += 1
                else:
                    entry.error_message = error_msg or "Push failed (unknown error)"
                    ip_errors.append(connector.name)
            except Exception as e:
                entry.error_message = str(e)[:500]
                ip_errors.append(connector.name)

        total_pushed += pushed
        total_errors.extend(ip_errors)
        results.append({"ip": ip, "pushed": pushed, "errors": ip_errors})

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actors_bulk_firewall_banned",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Bulk firewall banned {len(ips)} IPs (pushed {total_pushed} total)",
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {
        "status": "ok",
        "total_ips": len(ips),
        "total_pushed": total_pushed,
        "total_errors": len(total_errors),
        "results": results,
    }


@router.post("/actors/bulk-unblock")
async def bulk_unblock_actors(
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Unblock multiple threat actors at once."""
    body = await request.json()
    ips = body.get("ips", [])
    if not ips or not isinstance(ips, list):
        raise HTTPException(status_code=400, detail="ips list is required")

    from app.services.firewall_service import remove_everywhere

    unblocked = 0
    for ip in ips:
        result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
        actor = result.scalar_one_or_none()
        if actor and actor.current_status in ("temp_blocked", "perm_blocked", "firewall_banned"):
            actor.current_status = "monitored"
            actor.temp_block_until = None
            actor.perm_blocked_at = None
            actor.firewall_banned_at = None
            actor.updated_at = datetime.now(UTC)
            await remove_everywhere(db, ip)
            unblocked += 1

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actors_bulk_unblocked",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Bulk unblocked {unblocked} of {len(ips)} IPs",
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {"status": "ok", "total_ips": len(ips), "unblocked": unblocked}


@router.post("/actors/bulk-delete")
async def bulk_delete_actors(
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Delete multiple threat actors and their associated events."""
    body = await request.json()
    ips = body.get("ips", [])
    if not ips or not isinstance(ips, list):
        raise HTTPException(status_code=400, detail="ips list is required")

    deleted = 0
    for ip in ips:
        result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
        actor = result.scalar_one_or_none()
        if actor:
            await db.execute(sa_delete(FirewallBlocklist).where(FirewallBlocklist.threat_actor_id == actor.id))
            await db.execute(sa_delete(ThreatEvent).where(ThreatEvent.client_ip == ip))
            await db.delete(actor)
            deleted += 1

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actors_bulk_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Bulk deleted {deleted} threat actors and their events",
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {"status": "ok", "total_ips": len(ips), "deleted": deleted}


class BlockRequest(BaseModel):
    # Absent: a permanent block. Up to a year.
    minutes: int | None = Field(None, ge=1, le=525_600)


@router.post("/actors/{ip}/block")
async def block_threat_actor(
    ip: str,
    request: Request,
    data: BlockRequest | None = Body(None),
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Block an IP on every host: permanently, or for ``minutes``. LAN gateway and trusted
    IPs are refused (blocking the gateway cuts off the whole LAN)."""
    ip = _valid_ip(ip)
    _, _, reason = await _why_not_blockable(db, ip)
    if reason:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=reason)
    minutes = data.minutes if data else None

    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()

    now = datetime.now(UTC)
    if not actor:
        actor = ThreatActor(ip_address=ip, first_seen=now, last_seen=now)
        db.add(actor)
    else:
        actor.updated_at = now
    if minutes:
        # The same fields threat_service.apply_response sets for a temp_block.
        actor.current_status = "temp_blocked"
        actor.temp_block_until = now + timedelta(minutes=minutes)
    else:
        actor.current_status = "perm_blocked"
        actor.perm_blocked_at = now
        actor.temp_block_until = None

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actor_blocked",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Manually blocked IP: {ip}" + (f" for {minutes} minutes" if minutes else " permanently"),
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {"status": "blocked", "ip": ip}


@router.post("/actors/{ip}/firewall-ban")
async def firewall_ban_threat_actor(
    ip: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Escalate an IP to firewall_banned and push to all enabled firewall connectors."""
    from app.services.firewall_service import is_bannable

    if not is_bannable(ip):
        raise HTTPException(
            status_code=400,
            detail=f"{ip} is not a public address (LAN, loopback or the gateway); it cannot be firewall banned",
        )
    # Check that at least one enabled connector exists
    conn_result = await db.execute(select(FirewallConnector).where(FirewallConnector.enabled == True))
    connectors = conn_result.scalars().all()
    if not connectors:
        raise HTTPException(status_code=400, detail="No enabled firewall connectors configured")

    now = datetime.now(UTC)
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()

    if not actor:
        actor = ThreatActor(
            ip_address=ip,
            current_status="firewall_banned",
            firewall_banned_at=now,
            perm_blocked_at=now,
            first_seen=now,
            last_seen=now,
        )
        db.add(actor)
        await db.flush()
    else:
        actor.current_status = "firewall_banned"
        actor.firewall_banned_at = now
        if not actor.perm_blocked_at:
            actor.perm_blocked_at = now
        actor.updated_at = now

    # Create blocklist entries for each enabled connector and push
    from app.services.firewall_service import get_connector as get_fw_connector

    pushed = 0
    errors = []
    for connector in connectors:
        # Check if already pushed for this IP + connector
        existing = await db.execute(
            select(FirewallBlocklist).where(
                FirewallBlocklist.ip_address == ip,
                FirewallBlocklist.connector_id == connector.id,
                FirewallBlocklist.status == "pushed",
            )
        )
        if existing.scalar_one_or_none():
            pushed += 1
            continue

        entry = FirewallBlocklist(
            threat_actor_id=actor.id,
            ip_address=ip,
            connector_id=connector.id,
            status="pending",
        )
        db.add(entry)
        await db.flush()

        try:
            instance = get_fw_connector(connector)
            success, error_msg = await instance.add_to_blocklist(ip, "Ghostwire manual firewall ban")
            if success:
                entry.status = "pushed"
                entry.pushed_at = now
                pushed += 1
            else:
                entry.error_message = error_msg or "Push failed (unknown error)"
                errors.append(connector.name)
        except Exception as e:
            entry.error_message = str(e)[:500]
            errors.append(connector.name)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actor_firewall_banned",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Firewall banned IP: {ip} (pushed to {pushed} connector(s))",
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {
        "status": "firewall_banned",
        "ip": ip,
        "pushed": pushed,
        "errors": errors,
    }


@router.post("/actors/{ip}/unblock")
async def unblock_threat_actor(
    ip: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))
    actor = result.scalar_one_or_none()
    if not actor:
        raise HTTPException(status_code=404, detail="Threat actor not found")

    actor.current_status = "monitored"
    actor.temp_block_until = None
    actor.perm_blocked_at = None
    actor.firewall_banned_at = None
    actor.updated_at = datetime.now(UTC)

    # Unblocking used to leave the IP on every firewall it had been pushed to.
    from app.services.firewall_service import remove_everywhere

    removed = await remove_everywhere(db, ip)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_actor_unblocked",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Unblocked IP: {ip}" + (f" (removed from {removed} firewall(s))" if removed else ""),
        )
    )
    await db.commit()
    await _notify_nginx_reload()
    return {"status": "unblocked", "ip": ip, "firewalls_removed": removed}


# ── Threat Thresholds ──────────────────────────────────────────


@router.get("/thresholds", response_model=list[ThreatThresholdResponse])
async def list_thresholds(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatThreshold).order_by(ThreatThreshold.priority.desc()))
    return result.scalars().all()


@router.post("/thresholds", response_model=ThreatThresholdResponse, status_code=status.HTTP_201_CREATED)
async def create_threshold(
    data: ThreatThresholdCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    threshold = ThreatThreshold(**data.model_dump())
    db.add(threshold)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_threshold_created",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Created threat threshold: {data.name}",
        )
    )
    await db.commit()
    await db.refresh(threshold)
    return threshold


@router.put("/thresholds/{threshold_id}", response_model=ThreatThresholdResponse)
async def update_threshold(
    threshold_id: str,
    data: ThreatThresholdUpdate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatThreshold).where(ThreatThreshold.id == threshold_id))
    threshold = result.scalar_one_or_none()
    if not threshold:
        raise HTTPException(status_code=404, detail="Threshold not found")

    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(threshold, field, value)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_threshold_updated",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Updated threat threshold: {threshold.name}",
        )
    )
    await db.commit()
    await db.refresh(threshold)
    return threshold


@router.delete("/thresholds/{threshold_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_threshold(
    threshold_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(ThreatThreshold).where(ThreatThreshold.id == threshold_id))
    threshold = result.scalar_one_or_none()
    if not threshold:
        raise HTTPException(status_code=404, detail="Threshold not found")

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="threat_threshold_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Deleted threat threshold: {threshold.name}",
        )
    )
    await db.delete(threshold)
    await db.commit()
