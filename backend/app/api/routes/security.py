"""Security reporting: attacks (incidents), how far they got, and how each defence layer did.

An incident is one IP's burst of threat events: events from the same IP with no gap over
INCIDENT_GAP between them. Nothing is stored for it; it is worked out from threat_events
on each request (a week is ~15k rows), so no table or migration is needed and old data is
reported too.

For each incident the traffic log says what the attacker actually got, request by request:

- reached_app: the proxy passed it to a backend (upstream_addr set);
- decoy: the proxy answered 200 itself (the AI-agent decoy or a honeypot trap's fake page);
- blocked: the proxy refused it itself (403/444/429/401 with no backend);
- other: anything else the proxy answered itself (redirects to HTTPS and the like).

The defence timeline compares when each layer acted: the proxy deciding to block
(threat_actors.perm_blocked_at), the proxy actually refusing the IP (its first "blocked"
request), and each firewall receiving the ban (firewall_blocklist.pushed_at).
"""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.cache import cached_json
from app.core.database import get_db
from app.models.agent_detection import AgentDetection, AgentHoneytoken
from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.models.honeypot import HoneypotHit, IpEnrichment
from app.models.user import User
from app.models.waf import ThreatActor

router = APIRouter()

INCIDENT_GAP = "30 minutes"
# Requests just before the first event and after the last still belong to the attack.
TRAFFIC_MARGIN = timedelta(minutes=1)
SEVERITY_NAMES = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
PERIODS = {"24h": 1, "7d": 7, "30d": 30}

# The proxy refusing a request itself: WAF/blocklist 403, dropped (444), rate limited (429).
BLOCK_STATUSES = (401, 403, 429, 444)
OUTCOME_SQL = f"""CASE
    WHEN t.upstream_addr IS NOT NULL AND t.upstream_addr <> '' THEN 'reached_app'
    WHEN t.status = 200 THEN 'decoy'
    WHEN t.status IN {BLOCK_STATUSES} THEN 'blocked'
    ELSE 'other' END"""

_BURSTS_SQL = f"""
WITH e AS (
    SELECT client_ip, timestamp, category, severity, action_taken, host,
           CASE WHEN timestamp - lag(timestamp) OVER w > interval '{INCIDENT_GAP}'
                  OR lag(timestamp) OVER w IS NULL THEN 1 ELSE 0 END AS brk
    FROM threat_events
    WHERE timestamp >= :since
    WINDOW w AS (PARTITION BY client_ip ORDER BY timestamp)
), g AS (
    SELECT *, sum(brk) OVER (PARTITION BY client_ip ORDER BY timestamp) AS burst FROM e
), b AS (
    SELECT client_ip, burst, min(timestamp) AS started, max(timestamp) AS ended, count(*) AS events,
           array_remove(array_agg(DISTINCT category), NULL) AS categories,
           array_remove(array_agg(DISTINCT host), NULL) AS hosts,
           max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                             WHEN 'low' THEN 1 ELSE 0 END) AS severity,
           count(*) FILTER (WHERE action_taken IN ('blocked', 'blocklisted')) AS blocked_events
    FROM g GROUP BY client_ip, burst
)
SELECT *, (severity >= 3 OR blocked_events > 0 OR events >= 10) AS significant FROM b
"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters


def _since(period: str) -> datetime:
    return datetime.now(UTC) - timedelta(days=PERIODS.get(period, 7))


async def _bursts(db: AsyncSession, since: datetime) -> list[dict]:
    rows = (await db.execute(text(_BURSTS_SQL + " ORDER BY started DESC"), {"since": since})).mappings().all()
    return [dict(r) for r in rows]


async def _traffic_outcomes(db: AsyncSession, bursts: list[dict]) -> dict[int, dict]:
    """Requests per outcome for each burst (keyed by its index in ``bursts``)."""
    if not bursts:
        return {}
    params = {
        "ips": [b["client_ip"] for b in bursts],
        "starts": [b["started"] - TRAFFIC_MARGIN for b in bursts],
        "ends": [b["ended"] + TRAFFIC_MARGIN for b in bursts],
        "ns": list(range(len(bursts))),
    }
    sql = f"""
    WITH inc AS (
        SELECT * FROM unnest(CAST(:ips AS text[]), CAST(:starts AS timestamptz[]),
                             CAST(:ends AS timestamptz[]), CAST(:ns AS int[])) AS x(ip, s, e, n)
    )
    SELECT inc.n, {OUTCOME_SQL} AS outcome, count(*) AS requests,
           min(t.timestamp) AS first_at, max(t.timestamp) AS last_at
    FROM inc JOIN traffic_logs t ON t.client_ip = inc.ip AND t.timestamp BETWEEN inc.s AND inc.e
    GROUP BY inc.n, outcome
    """  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
    out: dict[int, dict] = {}
    for r in (await db.execute(text(sql), params)).mappings():
        o = out.setdefault(
            r["n"], {"requests": 0, "reached_app": 0, "decoy": 0, "blocked": 0, "other": 0, "first_blocked_at": None}
        )
        o[r["outcome"]] = r["requests"]
        o["requests"] += r["requests"]
        if r["outcome"] == "blocked":
            o["first_blocked_at"] = r["first_at"]
    return out


async def _ban_times(db: AsyncSession, ips: list[str]) -> tuple[dict, dict]:
    """Each IP's actor row and, per IP, the firewalls its ban reached and when."""
    if not ips:
        return {}, {}
    actors = {
        a.ip_address: a
        for a in (await db.execute(select(ThreatActor).where(ThreatActor.ip_address.in_(ips)))).scalars()
    }
    pushes: dict[str, list[dict]] = {}
    rows = await db.execute(
        select(
            FirewallBlocklist.ip_address,
            FirewallConnector.name,
            FirewallConnector.connector_type,
            FirewallBlocklist.status,
            func.min(FirewallBlocklist.pushed_at),
        )
        .join(FirewallConnector, FirewallConnector.id == FirewallBlocklist.connector_id)
        .where(FirewallBlocklist.ip_address.in_(ips), FirewallBlocklist.status.in_(["pushed", "pending"]))
        .group_by(
            FirewallBlocklist.ip_address,
            FirewallConnector.name,
            FirewallConnector.connector_type,
            FirewallBlocklist.status,
        )
    )
    for ip, name, ctype, status, pushed_at in rows:
        pushes.setdefault(ip, []).append({"firewall": name, "type": ctype, "status": status, "pushed_at": pushed_at})
    return actors, pushes


async def _enrichment(db: AsyncSession, ips: list[str]) -> dict[str, IpEnrichment]:
    if not ips:
        return {}
    rows = await db.execute(select(IpEnrichment).where(IpEnrichment.ip_address.in_(ips)))
    return {e.ip_address: e for e in rows.scalars()}


def _incident(b: dict, outcome: dict | None, actor, pushes: list[dict], enrich) -> dict:
    o = outcome or {"requests": 0, "reached_app": 0, "decoy": 0, "blocked": 0, "other": 0, "first_blocked_at": None}
    return {
        "ip": b["client_ip"],
        "started": b["started"],
        "ended": b["ended"],
        "events": b["events"],
        "categories": sorted(b["categories"] or []),
        "hosts": sorted(b["hosts"] or [])[:10],
        "severity": SEVERITY_NAMES.get(b["severity"], "info"),
        "significant": b["significant"],
        "requests": o["requests"],
        "reached_app": o["reached_app"],
        "decoy": o["decoy"],
        "blocked": o["blocked"],
        "other": o["other"],
        "first_blocked_at": o["first_blocked_at"],
        "status": actor.current_status if actor else None,
        "score": actor.threat_score if actor else None,
        "block_decided_at": actor.perm_blocked_at if actor else None,
        "firewall_banned_at": actor.firewall_banned_at if actor else None,
        "firewalls": pushes,
        "country_code": (actor.country_code if actor else None) or (enrich.country_code if enrich else None),
        "country_name": (actor.country_name if actor else None) or (enrich.country_name if enrich else None),
        "asn": enrich.asn if enrich else None,
        "as_name": (enrich.as_name or enrich.org) if enrich else None,
    }


@router.get("/incidents")
async def list_incidents(
    period: str = Query("7d", pattern="^(24h|7d|30d)$"),
    significant_only: bool = Query(True, alias="significant"),
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Attack bursts, newest first. ``significant`` (default) leaves out a few low-severity
    events that nothing blocked: AI-agent "suspected" pings and the like."""

    async def _compute():
        bursts = await _bursts(db, _since(period))
        shown = [b for b in bursts if b["significant"]] if significant_only else bursts
        page = shown[skip : skip + limit]
        ips = sorted({b["client_ip"] for b in page})
        outcomes = await _traffic_outcomes(db, page)
        actors, pushes = await _ban_times(db, ips)
        enrich = await _enrichment(db, ips)
        return {
            "total": len(shown),
            "all_total": len(bursts),
            "items": [
                _incident(
                    b,
                    outcomes.get(n),
                    actors.get(b["client_ip"]),
                    pushes.get(b["client_ip"], []),
                    enrich.get(b["client_ip"]),
                )
                for n, b in enumerate(page)
            ],
        }

    return await cached_json(
        f"security:incidents:{period}:{significant_only}:{skip}:{limit}", ttl=30, producer=_compute
    )


@router.get("/incidents/detail")
async def incident_detail(
    ip: str = Query(..., max_length=45),
    start: datetime = Query(...),
    end: datetime = Query(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """One attack: a request timeline by outcome, what it asked for, and when each defence acted."""
    if end < start or end - start > timedelta(days=2):
        raise HTTPException(status_code=400, detail="start and end must be in order and at most 2 days apart")
    s, e = start - TRAFFIC_MARGIN, end + TRAFFIC_MARGIN
    span = (e - s).total_seconds()
    step = next(x for x in (10, 30, 60, 300, 900, 3600, 10800) if span / x <= 90)
    params = {"ip": ip, "s": s, "e": e, "step": step}

    series = [
        dict(r)
        for r in (
            await db.execute(
                text(
                    f"""SELECT to_timestamp(floor(extract(epoch FROM t.timestamp) / :step) * :step) AS bucket,
                              {OUTCOME_SQL} AS outcome, count(*) AS requests
                       FROM traffic_logs t WHERE t.client_ip = :ip AND t.timestamp BETWEEN :s AND :e
                       GROUP BY 1, 2 ORDER BY 1"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
                ),
                params,
            )
        ).mappings()
    ]
    paths = [
        dict(r)
        for r in (
            await db.execute(
                text(
                    f"""SELECT t.request_uri AS path, {OUTCOME_SQL} AS outcome, count(*) AS requests,
                              array_agg(DISTINCT t.status) AS statuses, array_agg(DISTINCT h.domain) AS hosts
                       FROM traffic_logs t
                       LEFT JOIN LATERAL (
                           SELECT (p.domain_names::jsonb ->> 0) AS domain FROM proxy_hosts p WHERE p.id = t.proxy_host_id
                       ) h ON true
                       WHERE t.client_ip = :ip AND t.timestamp BETWEEN :s AND :e
                       GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 40"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
                ),
                params,
            )
        ).mappings()
    ]
    events = [
        dict(r)
        for r in (
            await db.execute(
                text(
                    """SELECT category, rule_name, severity, action_taken, count(*) AS events,
                              min(timestamp) AS first_at
                       FROM threat_events WHERE client_ip = :ip AND timestamp BETWEEN :s AND :e
                       GROUP BY 1, 2, 3, 4 ORDER BY first_at"""
                ),
                params,
            )
        ).mappings()
    ]
    agents = (
        (
            await db.execute(
                text(
                    """SELECT DISTINCT user_agent FROM traffic_logs
                   WHERE client_ip = :ip AND timestamp BETWEEN :s AND :e AND user_agent IS NOT NULL LIMIT 10"""
                ),
                params,
            )
        )
        .scalars()
        .all()
    )
    actors, pushes = await _ban_times(db, [ip])
    actor, enrich = actors.get(ip), (await _enrichment(db, [ip])).get(ip)

    totals = {"reached_app": 0, "decoy": 0, "blocked": 0, "other": 0}
    first_blocked = None
    for r in series:
        totals[r["outcome"]] += r["requests"]
        if r["outcome"] == "blocked" and first_blocked is None:
            first_blocked = r["bucket"]
    first_blocked_exact = (
        await db.execute(
            text(
                f"""SELECT min(t.timestamp) FROM traffic_logs t WHERE t.client_ip = :ip
                    AND t.timestamp BETWEEN :s AND :e AND ({OUTCOME_SQL}) = 'blocked'"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
            ),
            params,
        )
    ).scalar()
    after_decision = 0
    if actor and actor.perm_blocked_at:
        after_decision = (
            await db.execute(
                text(
                    f"""SELECT count(*) FROM traffic_logs t WHERE t.client_ip = :ip
                        AND t.timestamp BETWEEN :d AND :e AND ({OUTCOME_SQL}) = 'reached_app'"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
                ),
                {**params, "d": max(actor.perm_blocked_at, s)},
            )
        ).scalar()

    return {
        "ip": ip,
        "start": start,
        "end": end,
        "bucket_seconds": step,
        "series": series,
        "totals": totals,
        "paths": paths,
        "events": events,
        "user_agents": agents,
        "status": actor.current_status if actor else None,
        "score": actor.threat_score if actor else None,
        "block_decided_at": actor.perm_blocked_at if actor else None,
        "first_blocked_at": first_blocked_exact,
        "reached_app_after_block_decided": after_decision,
        "firewall_banned_at": actor.firewall_banned_at if actor else None,
        "firewalls": pushes.get(ip, []),
        "country_code": (actor.country_code if actor else None) or (enrich.country_code if enrich else None),
        "country_name": (actor.country_name if actor else None) or (enrich.country_name if enrich else None),
        "asn": enrich.asn if enrich else None,
        "as_name": (enrich.as_name or enrich.org) if enrich else None,
        "abuse_score": enrich.abuse_score if enrich else None,
        "is_datacenter": enrich.is_datacenter if enrich else None,
        "reverse_dns": enrich.reverse_dns if enrich else None,
    }


@router.get("/overview")
async def security_overview(
    period: str = Query("7d", pattern="^(24h|7d|30d)$"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Headline numbers, each defence layer's state, and who is attacking from where."""

    async def _compute():
        since = _since(period)
        bursts = await _bursts(db, since)
        significant = [b for b in bursts if b["significant"]]
        outcomes = await _traffic_outcomes(db, significant)
        reached = sum(o["reached_app"] for o in outcomes.values())
        decoys = sum(o["decoy"] for o in outcomes.values())

        blocked_requests = (
            await db.execute(
                text(
                    f"""SELECT coalesce(sum(requests), 0) FROM traffic_rollup_hourly
                        WHERE bucket >= :since AND upstream = '' AND internal = false AND status IN {BLOCK_STATUSES}"""  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
                ),
                {"since": since.replace(minute=0, second=0, microsecond=0)},
            )
        ).scalar()

        statuses = dict(
            (
                await db.execute(select(ThreatActor.current_status, func.count()).group_by(ThreatActor.current_status))
            ).all()
        )
        new_blocks = (await db.execute(select(func.count()).where(ThreatActor.perm_blocked_at >= since))).scalar()
        new_bans = (await db.execute(select(func.count()).where(ThreatActor.firewall_banned_at >= since))).scalar()

        firewalls = []
        for c in (await db.execute(select(FirewallConnector).order_by(FirewallConnector.name))).scalars():
            counts = dict(
                (
                    await db.execute(
                        select(FirewallBlocklist.status, func.count())
                        .where(FirewallBlocklist.connector_id == c.id)
                        .group_by(FirewallBlocklist.status)
                    )
                ).all()
            )
            failing = (
                await db.execute(
                    select(func.count()).where(
                        FirewallBlocklist.connector_id == c.id,
                        FirewallBlocklist.status == "pending",
                        FirewallBlocklist.error_message.is_not(None),
                    )
                )
            ).scalar()
            delay = (
                await db.execute(
                    select(
                        func.percentile_cont(0.5).within_group(
                            func.extract("epoch", FirewallBlocklist.pushed_at - ThreatActor.firewall_banned_at)
                        )
                    )
                    .join(ThreatActor, ThreatActor.id == FirewallBlocklist.threat_actor_id)
                    .where(
                        FirewallBlocklist.connector_id == c.id,
                        FirewallBlocklist.pushed_at >= since,
                        FirewallBlocklist.pushed_at >= ThreatActor.firewall_banned_at,
                    )
                )
            ).scalar()
            last_error = (
                await db.execute(
                    select(FirewallBlocklist.error_message)
                    .where(FirewallBlocklist.connector_id == c.id, FirewallBlocklist.status == "pending")
                    .where(FirewallBlocklist.error_message.is_not(None))
                    .limit(1)
                )
            ).scalar()
            firewalls.append(
                {
                    "id": c.id,
                    "name": c.name,
                    "type": c.connector_type,
                    "enabled": c.enabled,
                    "last_sync_at": c.last_sync_at,
                    "pushed": counts.get("pushed", 0),
                    "pending": counts.get("pending", 0),
                    "failing": failing,
                    "last_error": last_error,
                    "median_push_seconds": round(delay) if delay is not None else None,
                }
            )

        async def rows(sql: str, limit: int = 8) -> list[dict]:
            return [dict(r) for r in (await db.execute(text(sql + f" LIMIT {limit}"), {"since": since})).mappings()]

        countries = await rows(
            """SELECT coalesce(a.country_code, '??') AS code, max(a.country_name) AS name,
                      count(*) AS events, count(DISTINCT ev.client_ip) AS ips
               FROM threat_events ev LEFT JOIN threat_actors a ON a.ip_address = ev.client_ip
               WHERE ev.timestamp >= :since GROUP BY 1 ORDER BY events DESC"""
        )
        networks = await rows(
            """SELECT i.asn, max(coalesce(i.as_name, i.org)) AS name,
                      count(*) AS events, count(DISTINCT ev.client_ip) AS ips
               FROM threat_events ev JOIN ip_enrichments i ON i.ip_address = ev.client_ip
               WHERE ev.timestamp >= :since AND i.asn IS NOT NULL GROUP BY 1 ORDER BY events DESC"""
        )
        categories = await rows(
            """SELECT coalesce(category, 'other') AS category, count(*) AS events,
                      count(*) FILTER (WHERE action_taken IN ('blocked', 'blocklisted')) AS blocked
               FROM threat_events WHERE timestamp >= :since GROUP BY 1 ORDER BY events DESC""",
            12,
        )
        targets = await rows(
            """SELECT coalesce(host, '?') AS host, count(*) AS events, count(DISTINCT client_ip) AS ips
               FROM threat_events WHERE timestamp >= :since GROUP BY 1 ORDER BY events DESC"""
        )
        bucket = "hour" if period == "24h" else "day"
        timeline = await rows(
            f"""SELECT date_trunc('{bucket}', timestamp) AS bucket,
                       count(*) FILTER (WHERE action_taken IN ('blocked', 'blocklisted')) AS blocked,
                       count(*) FILTER (WHERE action_taken = 'deceived') AS deceived,
                       count(*) FILTER (WHERE action_taken NOT IN ('blocked', 'blocklisted', 'deceived')
                                        OR action_taken IS NULL) AS logged
                FROM threat_events WHERE timestamp >= :since GROUP BY 1 ORDER BY 1""",  # noqa: S608  only fixed SQL is interpolated; values are bound parameters
            1000,
        )

        agents = dict(
            (
                await db.execute(
                    select(AgentDetection.verdict, func.count())
                    .where(AgentDetection.last_seen >= since)
                    .group_by(AgentDetection.verdict)
                )
            ).all()
        )
        honeypot_hits = (await db.execute(select(func.count()).where(HoneypotHit.timestamp >= since))).scalar()
        honeytokens_used = (
            await db.execute(select(func.count()).where(AgentHoneytoken.used == True, AgentHoneytoken.used_at >= since))
        ).scalar()

        return {
            "period": period,
            "incidents": len(significant),
            "incidents_all": len(bursts),
            "attacking_ips": len({b["client_ip"] for b in bursts}),
            "attack_requests": sum(o["requests"] for o in outcomes.values()),
            "attack_requests_reached_app": reached,
            "attack_requests_decoyed": decoys,
            "requests_blocked": int(blocked_requests or 0),
            "blocks_new": new_blocks,
            "firewall_bans_new": new_bans,
            "actors": {
                "temp_blocked": statuses.get("temp_blocked", 0),
                "perm_blocked": statuses.get("perm_blocked", 0),
                "firewall_banned": statuses.get("firewall_banned", 0),
            },
            "firewalls": firewalls,
            "countries": countries,
            "networks": networks,
            "categories": categories,
            "targets": targets,
            "timeline": timeline,
            "agents": {
                "suspected": agents.get("suspected", 0),
                "confirmed": agents.get("confirmed", 0),
                "honeypot_hits": honeypot_hits,
                "honeytokens_used": honeytokens_used,
            },
        }

    return await cached_json(f"security:overview:{period}", ttl=30, producer=_compute)
