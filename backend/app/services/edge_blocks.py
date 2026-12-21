"""Ban what Cloudflare blocks: scanner probes stopped at the edge become threat events.

A Cloudflare firewall's "Ghostwire Block" rule blocks scanner probe paths (.env files,
.git folders ...) before they reach the proxy. That keeps the traffic off the server, but it
also hides the scanner: the honeypot never sees it, nothing raises its score, and it goes on
trying paths the rule doesn't cover until one gets through. So every few minutes this reads
the rule's blocks back from Cloudflare (CloudflareConnector.edge_blocks) and records each
probe as a threat event (category ``edge_probe``, high severity). The usual thresholds then
temp-block, block and finally firewall-ban the IP, which puts it on the Cloudflare list too.

Only blocks of a probe path count: a request the rule blocked because its IP or network was
already banned is not news. Nor are an already firewall-banned IP, a trusted one, or a
private address. Needs the token to have Zone Analytics Read; without it the connector's
test says so, and this skips the connector.
"""

import logging
from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.probe_paths import probe_paths
from app.models.firewall import FirewallConnector
from app.models.waf import ThreatActor
from app.services import host_lookup
from app.services.abuseipdb_report_service import _get_trusted_networks, _is_trusted
from app.services.threat_service import record_threat_event

logger = logging.getLogger(__name__)

CATEGORY = "edge_probe"
SEVERITY = "high"
RULE_NAME = "Cloudflare: scanner probe blocked"
POLL_SECONDS = 300
# Cloudflare's analytics trail the requests by a minute or two: read up to this long ago.
LAG = timedelta(minutes=2)
# The first read, and the furthest back after an outage (older blocks are history, not a
# scanner still at work).
FIRST_LOOKBACK = timedelta(minutes=15)
MAX_LOOKBACK = timedelta(hours=6)
# Events recorded per IP per read: three high-severity ones already reach a firewall ban, so
# a scanner that sent 500 probes doesn't write 500 rows.
MAX_EVENTS_PER_IP = 5

# The last error per connector, so a missing permission is logged once, not every pass.
_last_error: dict[str, str] = {}


async def import_connector(db: AsyncSession, connector: FirewallConnector) -> dict:
    """Read one Cloudflare firewall's new blocks and record the probes. Raises on failure."""
    from app.services.firewall_service import get_connector, is_bannable

    until = datetime.now(UTC) - LAG
    since = connector.edge_events_since or (until - FIRST_LOOKBACK)
    since = max(since, until - MAX_LOOKBACK)
    if since >= until:
        return {"read": 0, "recorded": 0, "ips": 0}

    events = await get_connector(connector).edge_blocks(since, until)
    paths = probe_paths(connector.probe_paths)
    trusted = await _get_trusted_networks(db)

    by_ip: dict[str, list[dict]] = defaultdict(list)
    for event in events:
        ip = (event.get("clientIP") or "").strip()
        if not ip or not is_bannable(ip) or _is_trusted(ip, trusted):
            continue
        if paths.matches(event.get("clientRequestPath")):
            by_ip[ip].append(event)

    banned = set()
    if by_ip:
        banned = set(
            (
                await db.execute(
                    select(ThreatActor.ip_address).where(
                        ThreatActor.ip_address.in_(list(by_ip)), ThreatActor.current_status == "firewall_banned"
                    )
                )
            ).scalars()
        )

    recorded = 0
    for ip, hits in by_ip.items():
        if ip in banned:
            continue
        for event in hits[:MAX_EVENTS_PER_IP]:
            host = event.get("clientRequestHTTPHost") or None
            path = event.get("clientRequestPath") or "/"
            query = event.get("clientRequestQuery") or ""
            await record_threat_event(
                db,
                client_ip=ip,
                category=CATEGORY,
                severity=SEVERITY,
                action_taken="blocked",
                request_method=event.get("clientRequestHTTPMethodName") or None,
                request_uri=(path + query)[:2000],
                user_agent=(event.get("userAgent") or None),
                host=host,
                proxy_host_id=await host_lookup.host_id_for(db, host),
                rule_name=RULE_NAME,
                matched_payload=f"Blocked at Cloudflare's edge (ray {event.get('rayName') or '?'})",
            )
            recorded += 1

    connector.edge_events_since = until
    await db.commit()
    return {"read": len(events), "recorded": recorded, "ips": len(by_ip) - len(banned & set(by_ip))}


async def import_all(db: AsyncSession) -> dict:
    """Every enabled Cloudflare firewall that blocks probes and learns from it. A failure is
    logged (once per new error) and the firewall is tried again next pass."""
    rows = (
        await db.execute(
            select(FirewallConnector.id, FirewallConnector.name).where(
                FirewallConnector.enabled == True,
                FirewallConnector.connector_type == "cloudflare",
                FirewallConnector.probe_block == True,
                FirewallConnector.learn_edge_blocks == True,
            )
        )
    ).all()
    totals = {"recorded": 0, "ips": 0, "failed": 0}
    for connector_id, name in rows:
        try:
            # Loaded afresh each time: a failure before rolls the session back, which expires
            # every object in it, and an async session can't reload one lazily.
            connector = await db.get(FirewallConnector, connector_id, populate_existing=True)
            if connector is None:
                continue
            result = await import_connector(db, connector)
        except Exception as e:
            await db.rollback()
            totals["failed"] += 1
            message = str(e)
            if _last_error.get(connector_id) != message:
                _last_error[connector_id] = message
                logger.warning("Can't read Cloudflare's blocks for %s: %s", name, message)
            continue
        _last_error.pop(connector_id, None)
        totals["recorded"] += result["recorded"]
        totals["ips"] += result["ips"]
    return totals
