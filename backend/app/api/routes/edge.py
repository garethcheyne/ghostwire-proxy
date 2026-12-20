"""Edge: the CDNs that can front a host, per-domain defaults, and DNS checks.

/api/edge/providers           what can front a host, and how many edge ranges each has
/api/edge/providers/refresh   fetch the providers' published ranges now
/api/edge/domains             per-domain defaults (CRUD), each with the hosts it covers
/api/edge/domains/{id}/apply  bring every host on the domain in line with its defaults
/api/edge/dns-check           is each name proxied through the CDN, per the DNS provider
"""

import re
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_admin_user, get_current_user
from app.core.database import get_db
from app.core.edge_providers import CDN_PROVIDERS, EDGE_PROVIDERS, origin_lock_error
from app.core.utils import get_client_ip
from app.models.audit_log import AuditLog
from app.models.edge_domain import EdgeDomain
from app.models.setting import Setting
from app.models.user import User
from app.services import edge_service
from app.services.trusted_proxy_service import SETTING_KEY, get_ranges, refresh_and_apply_ranges

router = APIRouter()

_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")


class EdgeSettings(BaseModel):
    cdn_provider: str = "none"
    origin_lock: bool = False
    origin_lock_allow_lan: bool = True

    @field_validator("cdn_provider")
    @classmethod
    def provider_known(cls, v: str) -> str:
        if v not in CDN_PROVIDERS:
            raise ValueError(f"CDN provider must be one of: {', '.join(CDN_PROVIDERS)}")
        return v

    @model_validator(mode="after")
    def lock_possible(self):
        error = origin_lock_error(self.cdn_provider, self.origin_lock)
        if error:
            raise ValueError(error)
        return self


class EdgeDomainCreate(EdgeSettings):
    domain: str

    @field_validator("domain")
    @classmethod
    def domain_ok(cls, v: str) -> str:
        v = v.strip().lower().rstrip(".")
        if len(v) > 253 or not _DOMAIN_RE.match(v):
            raise ValueError("Enter a domain such as example.com or lab.example.com")
        return v


class EdgeHost(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain_names: list[str]
    enabled: bool
    cdn_provider: str
    origin_lock: bool
    origin_lock_allow_lan: bool
    matches: bool = False


class EdgeDomainResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    domain: str
    cdn_provider: str
    origin_lock: bool
    origin_lock_allow_lan: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None
    hosts: list[EdgeHost] = []


def _audit(request: Request, user: User, action: str, details: str) -> AuditLog:
    return AuditLog(
        user_id=user.id,
        email=user.email,
        action=action,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent"),
        details=details,
    )


async def _respond(db: AsyncSession, domains: list[EdgeDomain]) -> list[EdgeDomainResponse]:
    grouped = await edge_service.hosts_by_domain(db, await edge_service.list_domains(db))
    out = []
    for d in domains:
        hosts = [
            EdgeHost.model_validate(h).model_copy(update={"matches": edge_service.matches_defaults(h, d)})
            for h in grouped.get(d.id, [])
        ]
        out.append(EdgeDomainResponse.model_validate(d).model_copy(update={"hosts": hosts}))
    return out


async def _get_domain(db: AsyncSession, domain_id: str) -> EdgeDomain:
    domain = (await db.execute(select(EdgeDomain).where(EdgeDomain.id == domain_id))).scalar_one_or_none()
    if not domain:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Domain not found")
    return domain


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------


@router.get("/providers")
async def list_providers(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Every service that can front a host, with its edge-range count."""
    ranges = await get_ranges(db)
    setting = (await db.execute(select(Setting).where(Setting.key == SETTING_KEY))).scalar_one_or_none()
    return {
        "providers": [
            {
                "id": p.id,
                "label": p.label,
                "description": p.description,
                "real_ip_header": p.real_ip_header,
                "lockable": p.lockable,
                "range_count": len(ranges.get(p.id) or []),
            }
            for p in EDGE_PROVIDERS.values()
        ],
        # None until the first fetch: the bundled snapshot is in use.
        "ranges_updated_at": setting.updated_at if setting else None,
    }


@router.post("/providers/refresh")
async def refresh_providers(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Fetch the providers' published edge ranges now (otherwise daily)."""
    counts = await refresh_and_apply_ranges(db)
    return {"range_counts": counts}


# ---------------------------------------------------------------------------
# Domain defaults
# ---------------------------------------------------------------------------


@router.get("/domains", response_model=list[EdgeDomainResponse])
async def list_edge_domains(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await _respond(db, await edge_service.list_domains(db))


@router.post("/domains", response_model=EdgeDomainResponse, status_code=status.HTTP_201_CREATED)
async def create_edge_domain(
    data: EdgeDomainCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    if (await db.execute(select(EdgeDomain).where(EdgeDomain.domain == data.domain))).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"{data.domain} already has defaults")
    domain = EdgeDomain(**data.model_dump())
    db.add(domain)
    db.add(
        _audit(request, current_user, "edge_domain_created", f"Edge defaults for {data.domain}: {_describe(domain)}")
    )
    await db.commit()
    return (await _respond(db, [domain]))[0]


@router.put("/domains/{domain_id}", response_model=EdgeDomainResponse)
async def update_edge_domain(
    domain_id: str,
    data: EdgeSettings,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Change the defaults. Existing hosts keep their values until applied."""
    domain = await _get_domain(db, domain_id)
    for field, value in data.model_dump().items():
        setattr(domain, field, value)
    db.add(
        _audit(request, current_user, "edge_domain_updated", f"Edge defaults for {domain.domain}: {_describe(domain)}")
    )
    await db.commit()
    return (await _respond(db, [domain]))[0]


@router.delete("/domains/{domain_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_edge_domain(
    domain_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Remove the defaults. Hosts keep the values they have."""
    domain = await _get_domain(db, domain_id)
    db.add(_audit(request, current_user, "edge_domain_deleted", f"Removed edge defaults for {domain.domain}"))
    await db.delete(domain)
    await db.commit()


@router.post("/domains/{domain_id}/apply")
async def apply_edge_domain(
    domain_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Give every host on the domain its defaults. Nothing is saved unless nginx accepts the result."""
    from app.api.routes.proxy_hosts import validate_and_apply

    domain = await _get_domain(db, domain_id)
    grouped = await edge_service.hosts_by_domain(db, await edge_service.list_domains(db))
    changed = [h for h in grouped.get(domain.id, []) if not edge_service.matches_defaults(h, domain)]
    if not changed:
        return {"updated": 0, "message": "Every host on this domain already has its defaults"}
    for host in changed:
        edge_service.apply_defaults(host, domain)
    names = ", ".join(h.domain_names[0] for h in changed if h.domain_names)
    db.add(
        _audit(
            request,
            current_user,
            "edge_domain_applied",
            f"Applied {domain.domain} edge defaults ({_describe(domain)}) to {len(changed)} host(s): {names}",
        )
    )
    ok, msg = await validate_and_apply(db)
    if not ok:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
    return {"updated": len(changed), "message": f"Updated {len(changed)} host(s)"}


def _describe(domain: EdgeDomain) -> str:
    provider = EDGE_PROVIDERS.get(domain.cdn_provider)
    text = provider.label if provider else domain.cdn_provider
    if domain.origin_lock:
        text += ", origin locked" + (" (LAN allowed)" if domain.origin_lock_allow_lan else "")
    return text


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------


class DnsCheckRequest(BaseModel):
    names: list[str]

    @field_validator("names")
    @classmethod
    def not_too_many(cls, v: list[str]) -> list[str]:
        if len(v) > 500:
            raise ValueError("At most 500 names at a time")
        return v


@router.post("/dns-check")
async def dns_check(
    data: DnsCheckRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """For each name: proxied, dns_only, missing, unmanaged (no connected DNS provider has
    its zone) or error. A host locked to Cloudflare whose name isn't proxied goes offline."""
    return {"status": await edge_service.dns_status(db, data.names)}
