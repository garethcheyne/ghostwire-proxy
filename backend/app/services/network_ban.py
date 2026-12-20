"""Banned networks (ASNs): the rules, the suggestions, and keeping Cloudflare in step.

Where a ban is enforced:
- the proxy: agent_detect.access() looks each request's ASN up in the ASN database
  (geoip_service) and answers a banned one with 403, on every host;
- Cloudflare firewalls: their "Ghostwire Block" rule gets ``or (ip.src.asnum in {...})``
  (CloudflareConnector.sync_asns), so the visitor is stopped at the edge.
Router firewalls are left out: a cloud's ASN announces thousands of ranges.

A ban that would cut off your own access is refused: a reserved AS number, the network you
are signed in from, one an admin signed in from in the last 30 days, or one that holds a
Known IP marked trusted or an address on the WAF's trusted list.
"""

import ipaddress
import json
import logging
import re
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.auth import AuthSession
from app.models.firewall import FirewallConnector
from app.models.honeypot import IpEnrichment
from app.models.known_ip import KnownIp
from app.models.network_ban import NetworkBan
from app.models.setting import Setting
from app.models.waf import ThreatActor
from app.services.geoip_service import lookup_asn

logger = logging.getLogger(__name__)

BLOCKED_STATUSES = ("temp_blocked", "perm_blocked", "firewall_banned")

# AS numbers no real network announces (RFC 6996, 5398, 7300, 6793).
_RESERVED = [(0, 0), (23456, 23456), (64496, 65551), (4200000000, 4294967295)]


# Cloudflare caps a rule's expression at 4 KB on most plans; this many AS numbers fit with room
# to spare beside the list check and whatever an adopted rule already had.
MAX_BANNED_NETWORKS = 300


def parse_asn(value: str | int) -> int | None:
    """15169, "15169", "AS15169" or "as15169 Google LLC" → 15169; None if it isn't one.

    The number must be followed by the end or a space, so "203.0.113.0/24", "2001:db8::"
    or "1.2.3.4:443" aren't read as AS203, AS2001 or AS1."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 < value < 2**32 else None
    match = re.match(r"^\s*(?:AS)?(\d{1,10})(?:\s.*)?$", str(value), re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    number = int(match.group(1))
    return number if 0 < number < 2**32 else None


def is_reserved(asn: int) -> bool:
    return any(low <= asn <= high for low, high in _RESERVED)


def _public(ip: str | None) -> str | None:
    try:
        return ip if ip and ipaddress.ip_address(ip.strip()).is_global else None
    except ValueError:
        return None


async def asn_of_ip(db: AsyncSession, ip: str) -> tuple[int | None, str | None]:
    """An address's (ASN, name): the ASN database, else what the IP lookups recorded."""
    number, name = lookup_asn(ip)
    if number:
        return number, name
    enrich = (await db.execute(select(IpEnrichment).where(IpEnrichment.ip_address == ip))).scalar_one_or_none()
    if enrich and enrich.asn:
        return parse_asn(enrich.asn), enrich.as_name or enrich.org
    return None, None


async def name_of_asn(db: AsyncSession, asn: int) -> str | None:
    """A network's name from the IP lookups (the ASN database maps addresses, not numbers)."""
    row = (
        await db.execute(
            select(func.max(func.coalesce(IpEnrichment.as_name, IpEnrichment.org))).where(
                IpEnrichment.asn == f"AS{asn}"
            )
        )
    ).scalar()
    return row


async def why_not_bannable(db: AsyncSession, asn: int, client_ip: str | None) -> str | None:
    """Why banning ``asn`` would be a mistake, or None when it is fine to ban."""
    if is_reserved(asn):
        return f"AS{asn} is a reserved or private AS number; no public network uses it."

    own = _public(client_ip)
    if own and (await asn_of_ip(db, own))[0] == asn:
        return f"AS{asn} is the network you are connected from ({own}); banning it would lock you out."

    since = datetime.now(UTC) - timedelta(days=30)
    signed_in = (
        await db.execute(
            select(AuthSession.ip_address).where(AuthSession.updated_at >= since, AuthSession.ip_address.isnot(None))
        )
    ).scalars()
    for ip in {_public(ip) for ip in signed_in} - {None}:
        if (await asn_of_ip(db, ip))[0] == asn:
            return f"Someone signed in to Ghostwire from AS{asn} in the last 30 days; banning it could lock them out."

    trusted = (await db.execute(select(KnownIp).where(KnownIp.trusted == True))).scalars()
    for known in trusted:
        ip = _public(known.ip_address)
        if ip and (await asn_of_ip(db, ip))[0] == asn:
            return f"AS{asn} holds {ip}, a Known IP marked trusted ('{known.label}')."

    setting = (await db.execute(select(Setting).where(Setting.key == "trusted_ips"))).scalar_one_or_none()
    try:
        trusted_list = json.loads(setting.value) if setting and setting.value else []
    except (ValueError, TypeError):
        trusted_list = []
    for entry in trusted_list if isinstance(trusted_list, list) else []:
        try:
            ip = _public(str(ipaddress.ip_network(str(entry).strip(), strict=False).network_address))
        except ValueError:
            continue
        if ip and (await asn_of_ip(db, ip))[0] == asn:
            return f"AS{asn} holds {entry}, which is on the WAF's trusted list."
    return None


async def banned_asns(db: AsyncSession) -> list[int]:
    return sorted((await db.execute(select(NetworkBan.asn))).scalars().all())


async def attackers_by_asn(db: AsyncSession, asns: list[int] | None = None, since: datetime | None = None) -> dict:
    """Per network: attacking IPs, how many are blocked, their events, last seen."""
    blocked = func.count().filter(ThreatActor.current_status.in_(BLOCKED_STATUSES))
    query = (
        select(
            IpEnrichment.asn,
            func.max(func.coalesce(IpEnrichment.as_name, IpEnrichment.org)),
            func.count(),
            blocked,
            func.coalesce(func.sum(ThreatActor.total_events), 0),
            func.max(ThreatActor.last_seen),
        )
        .join(IpEnrichment, IpEnrichment.ip_address == ThreatActor.ip_address)
        .where(IpEnrichment.asn.isnot(None))
        .group_by(IpEnrichment.asn)
    )
    if asns is not None:
        query = query.where(IpEnrichment.asn.in_([f"AS{a}" for a in asns]))
    if since is not None:
        query = query.where(ThreatActor.last_seen >= since)
    out = {}
    for asn, name, ips, blocked_ips, events, last_seen in (await db.execute(query)).all():
        number = parse_asn(asn)
        if number:
            out[number] = {
                "name": name,
                "ips": ips,
                "blocked_ips": blocked_ips,
                "events": int(events),
                "last_seen": last_seen.isoformat() if last_seen else None,
            }
    return out


async def suggestions(db: AsyncSession, min_blocked: int = 3, days: int = 30, limit: int = 20) -> list[dict]:
    """Networks with several blocked attackers in the last ``days``, not banned yet."""
    stats = await attackers_by_asn(db, since=datetime.now(UTC) - timedelta(days=days))
    banned = set(await banned_asns(db))
    rows = [
        {"asn": asn, **s}
        for asn, s in stats.items()
        if s["blocked_ips"] >= min_blocked and asn not in banned and not is_reserved(asn)
    ]
    rows.sort(key=lambda r: (r["blocked_ips"], r["events"]), reverse=True)
    return rows[:limit]


async def sync_connector(db: AsyncSession, connector_id: str, force: bool = False) -> tuple[bool | None, str, int]:
    """Send the banned networks to one Cloudflare firewall; returns (ok, detail, how many).

    ok is None when there was nothing to send: the firewall already has this list, or nothing
    was ever banned (``asn_synced`` NULL and an empty list: nothing to add or remove). ``force``
    (the Sync button) sends it anyway, which also repairs a rule edited in Cloudflare.

    The connector's row is locked (FOR UPDATE) from reading the list until ``asn_synced`` is
    committed, so the push task and the Sync button can't both send and leave the older list
    at Cloudflare while ``asn_synced`` names the newer one. The commit releases it.
    """
    from app.services.firewall_service import get_connector

    connector = (
        await db.execute(
            select(FirewallConnector)
            .where(FirewallConnector.id == connector_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    asns = await banned_asns(db)
    current = ",".join(str(a) for a in asns)
    if connector is None or (not force and (connector.asn_synced or "") == current):
        await db.commit()
        return None, "up to date", len(asns)
    try:
        ok, message = await get_connector(connector).sync_asns(asns)
    except Exception as e:
        ok, message = False, str(e)
    if ok:
        connector.asn_synced = current
        connector.last_sync_at = datetime.now(UTC)
    await db.commit()
    return ok, message, len(asns)


async def sync_cloudflare(db: AsyncSession) -> dict:
    """Bring every enabled Cloudflare firewall's ASN clause in line with the banned list.

    Run by the firewall-push task each pass; a firewall already in step isn't called, so
    this costs nothing until the list changes. A failure is logged and left for the next pass.
    """
    ids = (
        await db.execute(
            select(FirewallConnector.id, FirewallConnector.name).where(
                FirewallConnector.enabled == True,
                FirewallConnector.connector_type == "cloudflare",
            )
        )
    ).all()
    await db.commit()
    synced = failed = 0
    for connector_id, name in ids:
        ok, message, _ = await sync_connector(db, connector_id)
        if ok:
            synced += 1
        elif ok is False:
            logger.warning(f"Banned networks not sent to {name}: {message}")
            failed += 1
    return {"synced": synced, "failed": failed}
