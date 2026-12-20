"""Banned networks (ASNs): list, suggest, look up, ban and unban. See services/network_ban.py."""

import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_admin_user, get_current_user
from app.core.database import get_db
from app.core.utils import get_client_ip
from app.models.audit_log import AuditLog
from app.models.firewall import FirewallConnector
from app.models.network_ban import NetworkBan
from app.models.user import User
from app.services import network_ban
from app.services.firewall_service import PUSH_REQUESTED
from app.services.geoip_service import get_db_info

router = APIRouter()


class NetworkBanCreate(BaseModel):
    asn: str | int = Field(description="15169, AS15169, or an IP address on that network")
    name: str | None = Field(default=None, max_length=255)
    reason: str | None = Field(default=None, max_length=2000)


async def _resolve(db: AsyncSession, value: str | int) -> tuple[int, str | None, str | None]:
    """(ASN, name, the IP it came from) for an AS number or an address on that network."""
    text = str(value).strip()
    try:
        ipaddress.ip_address(text)
    except ValueError:
        asn = network_ban.parse_asn(text)
        if asn is None:
            raise HTTPException(status_code=422, detail=f"'{text}' isn't an AS number or an IP address") from None
        return asn, await network_ban.name_of_asn(db, asn), None
    asn, name = await network_ban.asn_of_ip(db, text)
    if asn is None:
        raise HTTPException(status_code=422, detail=f"No network is known for {text} (is the ASN database installed?)")
    return asn, name or await network_ban.name_of_asn(db, asn), text


@router.get("/")
async def list_network_bans(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Every banned network with its attackers, and where the bans are enforced."""
    bans = (
        await db.execute(
            select(NetworkBan, User.email)
            .outerjoin(User, User.id == NetworkBan.created_by)
            .order_by(NetworkBan.created_at.desc())
        )
    ).all()
    stats = await network_ban.attackers_by_asn(db, asns=[b.asn for b, _ in bans]) if bans else {}
    current = ",".join(str(a) for a in sorted(b.asn for b, _ in bans))
    connectors = (await db.execute(select(FirewallConnector).where(FirewallConnector.enabled == True))).scalars().all()
    empty = {"ips": 0, "blocked_ips": 0, "events": 0, "last_seen": None}
    return {
        "items": [
            {
                "id": b.id,
                "asn": b.asn,
                "name": b.name or stats.get(b.asn, {}).get("name"),
                "reason": b.reason,
                "created_at": b.created_at.isoformat() if b.created_at else None,
                "created_by": email,
                **{k: v for k, v in stats.get(b.asn, empty).items() if k != "name"},
            }
            for b, email in bans
        ],
        "enforcement": {
            "proxy": get_db_info("asn"),
            "cloudflare": [
                {
                    "id": c.id,
                    "name": c.name,
                    "synced": (c.asn_synced or "") == current,
                    "last_sync_at": c.last_sync_at.isoformat() if c.last_sync_at else None,
                }
                for c in connectors
                if c.connector_type == "cloudflare"
            ],
            "other_firewalls": [c.name for c in connectors if c.connector_type != "cloudflare"],
        },
    }


@router.get("/suggestions")
async def network_ban_suggestions(
    min_blocked: int = Query(3, ge=1, le=100),
    days: int = Query(30, ge=1, le=365),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Networks that several blocked attackers came from, not banned yet."""
    return await network_ban.suggestions(db, min_blocked=min_blocked, days=days)


@router.get("/lookup")
async def lookup_network(
    request: Request,
    q: str = Query(..., min_length=1, max_length=64, description="AS number or IP address"),
    # Admins only: it's the ban form's check, and its reasons describe who signs in from where.
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """What banning this network would mean: its name, attackers, and any reason not to."""
    asn, name, ip = await _resolve(db, q)
    stats = (await network_ban.attackers_by_asn(db, asns=[asn])).get(asn, {})
    banned = (await db.execute(select(NetworkBan.id).where(NetworkBan.asn == asn))).scalar_one_or_none()
    return {
        "asn": asn,
        "name": name or stats.get("name"),
        "ip": ip,
        "ips": stats.get("ips", 0),
        "blocked_ips": stats.get("blocked_ips", 0),
        "events": stats.get("events", 0),
        "banned": banned is not None,
        "not_bannable": await network_ban.why_not_bannable(db, asn, get_client_ip(request)),
    }


@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_network_ban(
    payload: NetworkBanCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    asn, name, _ = await _resolve(db, payload.asn)
    if (await db.execute(select(NetworkBan.id).where(NetworkBan.asn == asn))).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"AS{asn} is already banned")
    reason = await network_ban.why_not_bannable(db, asn, get_client_ip(request))
    if reason:
        raise HTTPException(status_code=422, detail=reason)
    if (await db.execute(select(func.count(NetworkBan.id)))).scalar_one() >= network_ban.MAX_BANNED_NETWORKS:
        raise HTTPException(
            status_code=422,
            detail=f"{network_ban.MAX_BANNED_NETWORKS} networks are banned already, as many as a Cloudflare "
            "rule holds; unban one first.",
        )

    ban = NetworkBan(asn=asn, name=payload.name or name, reason=payload.reason, created_by=current_user.id)
    db.add(ban)
    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="network_banned",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Banned AS{asn}"
            + (f" ({ban.name})" if ban.name else "")
            + (f": {payload.reason}" if payload.reason else ""),
        )
    )
    # Cloudflare firewalls get it at the firewall-push task's next pass, which this wakes.
    db.info[PUSH_REQUESTED] = True
    try:
        await db.commit()
    except IntegrityError:  # banned by someone else since the check above
        await db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=f"AS{asn} is already banned") from None
    await db.refresh(ban)
    return {"id": ban.id, "asn": ban.asn, "name": ban.name, "reason": ban.reason}


@router.delete("/{ban_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_network_ban(
    ban_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    ban = (await db.execute(select(NetworkBan).where(NetworkBan.id == ban_id))).scalar_one_or_none()
    if not ban:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network ban not found")
    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="network_unbanned",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Unbanned AS{ban.asn}" + (f" ({ban.name})" if ban.name else ""),
        )
    )
    await db.delete(ban)
    db.info[PUSH_REQUESTED] = True
    await db.commit()
