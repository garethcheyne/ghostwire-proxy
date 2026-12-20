"""Edge defaults per domain, and what the DNS says about a host's names.

A host belongs to the most specific EdgeDomain that covers all of its names
(app.core.edge_providers.covering_domain). New hosts take that domain's values
unless they set their own; apply_domain() brings existing hosts in line.
"""

import logging

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.edge_providers import covering_domain
from app.core.security import decrypt_data
from app.models.dns_provider import DnsProvider, DnsZone
from app.models.edge_domain import EdgeDomain
from app.models.proxy_host import ProxyHost
from app.services.cloudflare_service import CLOUDFLARE_API_BASE, CloudflareClient

logger = logging.getLogger(__name__)

EDGE_FIELDS = ("cdn_provider", "origin_lock", "origin_lock_allow_lan")


async def list_domains(db: AsyncSession) -> list[EdgeDomain]:
    return list((await db.execute(select(EdgeDomain).order_by(EdgeDomain.domain))).scalars().all())


async def defaults_for(db: AsyncSession, host_names: list[str]) -> EdgeDomain | None:
    """The domain defaults a host with these names starts with, if any cover it."""
    domains = await list_domains(db)
    best = covering_domain(host_names, [d.domain for d in domains])
    return next((d for d in domains if d.domain == best), None)


def apply_defaults(host: ProxyHost, domain: EdgeDomain) -> None:
    for field in EDGE_FIELDS:
        setattr(host, field, getattr(domain, field))


def matches_defaults(host: ProxyHost, domain: EdgeDomain) -> bool:
    if host.cdn_provider != domain.cdn_provider or bool(host.origin_lock) != bool(domain.origin_lock):
        return False
    # allow_lan only matters while the lock is on
    return not domain.origin_lock or bool(host.origin_lock_allow_lan) == bool(domain.origin_lock_allow_lan)


async def hosts_by_domain(db: AsyncSession, domains: list[EdgeDomain]) -> dict[str, list[ProxyHost]]:
    """Each domain's hosts (by EdgeDomain.id): the hosts whose most specific covering domain it is."""
    hosts = (await db.execute(select(ProxyHost).order_by(ProxyHost.created_at))).scalars().all()
    by_name = {d.domain: d.id for d in domains}
    grouped: dict[str, list[ProxyHost]] = {d.id: [] for d in domains}
    for host in hosts:
        best = covering_domain(list(host.domain_names or []), list(by_name))
        if best:
            grouped[by_name[best]].append(host)
    return grouped


# ---------------------------------------------------------------------------
# DNS: is each name actually proxied through the CDN?
# ---------------------------------------------------------------------------


async def _zone_records(client: CloudflareClient, zone_id: str) -> list[dict]:
    """Every record in the zone (the client's own list stops at the first 100)."""
    records: list[dict] = []
    async with httpx.AsyncClient(timeout=15.0) as http:
        page = 1
        while True:
            resp = await http.get(
                f"{CLOUDFLARE_API_BASE}/zones/{zone_id}/dns_records",
                headers=client.headers,
                params={"per_page": 500, "page": page},
            )
            data = resp.json()
            if not data.get("success"):
                raise RuntimeError((data.get("errors") or [{}])[0].get("message", "Cloudflare refused the request"))
            records.extend(data.get("result") or [])
            info = data.get("result_info") or {}
            if page >= (info.get("total_pages") or 1):
                return records
            page += 1


def _record_status(name: str, records: list[dict]) -> str:
    """proxied, dns_only or missing, for one name, from its zone's records."""
    web = [r for r in records if r.get("type") in ("A", "AAAA", "CNAME")]
    exact = [r for r in web if r.get("name", "").lower() == name]
    if not exact:
        # A wildcard answers for names with no record of their own.
        parent = name.split(".", 1)[1] if "." in name else ""
        exact = [r for r in web if r.get("name", "").lower() == f"*.{parent}"]
    if not exact:
        return "missing"
    return "proxied" if all(r.get("proxied") for r in exact) else "dns_only"


async def dns_status(db: AsyncSession, names: list[str]) -> dict[str, str]:
    """For each name: proxied, dns_only, missing (no record in a zone we manage),
    unmanaged (not in any zone of a connected Cloudflare DNS provider) or error."""
    wanted = sorted({n.lower().strip() for n in names if n and n.strip() and not n.startswith("*.")})
    result = dict.fromkeys(wanted, "unmanaged")
    if not wanted:
        return result

    rows = (
        await db.execute(
            select(DnsZone, DnsProvider)
            .join(DnsProvider, DnsProvider.id == DnsZone.provider_id)
            .where(DnsProvider.enabled == True, DnsProvider.provider_type == "cloudflare")
        )
    ).all()
    zones = sorted(rows, key=lambda r: len(r[0].name), reverse=True)  # most specific zone first

    cache: dict[str, list[dict] | None] = {}
    for name in wanted:
        match = next((r for r in zones if name == r[0].name.lower() or name.endswith("." + r[0].name.lower())), None)
        if not match:
            continue
        zone, provider = match
        if zone.zone_id not in cache:
            try:
                client = CloudflareClient(decrypt_data(provider.api_key))
                cache[zone.zone_id] = await _zone_records(client, zone.zone_id)
            except Exception as e:
                logger.warning(f"Could not read DNS records for {zone.name}: {e}")
                cache[zone.zone_id] = None
        records = cache[zone.zone_id]
        result[name] = "error" if records is None else _record_status(name, records)
    return result
