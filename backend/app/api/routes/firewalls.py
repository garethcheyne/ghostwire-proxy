"""Firewall connector API routes."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_admin_user, get_current_user
from app.core.cache import cache_delete_prefix, cached_json
from app.core.database import get_db
from app.core.utils import get_client_ip
from app.models.audit_log import AuditLog
from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.models.user import User
from app.models.waf import ThreatActor
from app.schemas.firewall import (
    FirewallBanStatus,
    FirewallBlocklistResponse,
    FirewallConnectorCreate,
    FirewallConnectorResponse,
    FirewallConnectorUpdate,
    ProbePathsInfo,
)
from app.services.firewall_service import assign_to_firewalls, is_bannable
from app.services.firewall_service import get_connector as get_firewall_connector

router = APIRouter()


@router.get("/status")
async def firewall_status(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Check if any enabled firewall connectors are configured."""

    async def _compute():
        result = await db.execute(select(func.count(FirewallConnector.id)).where(FirewallConnector.enabled == True))
        count = result.scalar() or 0
        return {"has_enabled_connectors": count > 0, "enabled_count": int(count)}

    return await cached_json("firewalls:status", ttl=30, producer=_compute)


@router.get("", response_model=list[FirewallConnectorResponse])
async def list_connectors(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    async def _compute():
        result = await db.execute(select(FirewallConnector).order_by(FirewallConnector.name))
        return [
            FirewallConnectorResponse.model_validate(c, from_attributes=True).model_dump(mode="json")
            for c in result.scalars().all()
        ]

    return await cached_json("firewalls:list", ttl=30, producer=_compute)


@router.get("/probe-paths", response_model=ProbePathsInfo)
async def builtin_probe_paths(current_user: User = Depends(get_current_user)):
    """The scanner probe paths a Cloudflare firewall blocks for every site (app.core.probe_paths)."""
    return ProbePathsInfo()


async def _apply_rule(connector: FirewallConnector) -> dict:
    """Bring a Cloudflare firewall's rule in line with its probe settings, now rather than at
    the next ban. A failure is reported, not raised: the settings are saved either way and
    the next ban push tries again."""
    instance = get_firewall_connector(connector)
    try:
        result = await instance.ensure_firewall_rule()
    except Exception as e:
        return {"success": False, "error": str(e)}
    if result.get("success"):
        return {"success": True, "message": "; ".join(f"{r['item']}: {r['detail']}" for r in result.get("results", []))}
    return {"success": False, "error": result.get("error", "Cloudflare refused the rule")}


@router.post("", response_model=FirewallConnectorResponse, status_code=status.HTTP_201_CREATED)
async def create_connector(
    data: FirewallConnectorCreate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    from app.core.security import encrypt_data

    connector = FirewallConnector(
        name=data.name,
        connector_type=data.connector_type,
        host=data.host,
        port=data.port,
        username=data.username,
        password=encrypt_data(data.password) if data.password else None,
        api_key=encrypt_data(data.api_key) if data.api_key else None,
        site_id=data.site_id,
        address_list_name=data.address_list_name,
        enabled=data.enabled,
        probe_block=data.probe_block,
        probe_paths=data.probe_paths,
        learn_edge_blocks=data.learn_edge_blocks,
    )
    db.add(connector)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="firewall_connector_created",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Created firewall connector: {data.name} ({data.connector_type})",
        )
    )
    await db.commit()
    await cache_delete_prefix("firewalls:")
    await db.refresh(connector)
    response = FirewallConnectorResponse.model_validate(connector)
    # A new Cloudflare firewall blocks the probe paths from the start, not from its first ban.
    if connector.connector_type == "cloudflare" and connector.enabled and connector.probe_block:
        response.rule_result = await _apply_rule(connector)
    return response


@router.get("/{connector_id}", response_model=FirewallConnectorResponse)
async def get_connector(
    connector_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")
    return connector


@router.put("/{connector_id}", response_model=FirewallConnectorResponse)
async def update_connector(
    connector_id: str,
    data: FirewallConnectorUpdate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    from app.core.security import encrypt_data

    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    update_data = data.model_dump(exclude_unset=True)
    if update_data.get("password"):
        update_data["password"] = encrypt_data(update_data["password"])
    if update_data.get("api_key"):
        update_data["api_key"] = encrypt_data(update_data["api_key"])

    probe_fields = ("probe_block", "probe_paths", "enabled")
    probes_changed = connector.connector_type == "cloudflare" and any(
        field in update_data and getattr(connector, field) != update_data[field] for field in probe_fields
    )
    for field, value in update_data.items():
        setattr(connector, field, value)

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="firewall_connector_updated",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Updated firewall connector: {connector.name}",
        )
    )
    await db.commit()
    await cache_delete_prefix("firewalls:")
    await db.refresh(connector)
    response = FirewallConnectorResponse.model_validate(connector)
    if probes_changed and connector.enabled:
        response.rule_result = await _apply_rule(connector)
    return response


@router.delete("/{connector_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_connector(
    connector_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="firewall_connector_deleted",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Deleted firewall connector: {connector.name}",
        )
    )
    await db.delete(connector)
    await db.commit()
    await cache_delete_prefix("firewalls:")


@router.post("/{connector_id}/test")
async def test_connector(
    connector_id: str,
    current_user: User = Depends(get_current_admin_user),  # noqa: PT028  a FastAPI route named test_*, not a pytest test
    db: AsyncSession = Depends(get_db),  # noqa: PT028  a FastAPI route named test_*, not a pytest test
):
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    instance = get_firewall_connector(connector)
    test_result = await instance.test_connection()
    return test_result


@router.post("/{connector_id}/ensure-rule")
async def ensure_firewall_rule(
    connector_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Ensure the firewall rule exists that enforces blocking for the IP group.

    For UniFi: Creates a WAN_IN drop rule using the ghostwire-blocked IP group.
    This makes the blocklist actually block traffic at the router level.
    """
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    instance = get_firewall_connector(connector)

    # Check if this connector type supports ensure_firewall_rule
    if not hasattr(instance, 'ensure_firewall_rule'):
        return {
            "success": False,
            "error": f"Connector type '{connector.connector_type}' does not support automatic rule creation",
        }

    rule_result = await instance.ensure_firewall_rule()

    if rule_result.get("success"):
        db.add(
            AuditLog(
                user_id=current_user.id,
                email=current_user.email,
                action="firewall_rule_ensured",
                ip_address=get_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                details=f"Ensured firewall rule for {connector.name}: {rule_result.get('message', '')}",
            )
        )
        await db.commit()
    await cache_delete_prefix("firewalls:")

    return rule_result


@router.post("/{connector_id}/test-block")
async def test_block(
    connector_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),  # noqa: PT028  a FastAPI route named test_*, not a pytest test
    db: AsyncSession = Depends(get_db),  # noqa: PT028  a FastAPI route named test_*, not a pytest test
):
    """Test adding and removing a block - uses a safe test IP (192.0.2.1 from TEST-NET-1)."""
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    instance = get_firewall_connector(connector)
    test_ip = "192.0.2.1"  # TEST-NET-1 (RFC 5737) - safe for testing

    # Step 1: Add the test block
    add_result = await instance.add_to_blocklist(test_ip, "Ghostwire test block - will be removed")
    if not add_result:
        return {"success": False, "step": "add", "error": f"Failed to add {test_ip} to blocklist"}

    # Step 2: Remove the test block
    remove_result = await instance.remove_from_blocklist(test_ip)
    if not remove_result:
        return {
            "success": False,
            "step": "remove",
            "error": f"Added {test_ip} but failed to remove it - please remove manually",
        }

    # Log the test
    db.add(
        AuditLog(
            user_id=current_user.id,
            email=current_user.email,
            action="firewall_test_block",
            ip_address=get_client_ip(request),
            user_agent=request.headers.get("user-agent"),
            details=f"Tested block/unblock on {connector.name} with IP {test_ip}",
        )
    )
    await db.commit()
    await cache_delete_prefix("firewalls:")

    return {"success": True, "message": f"Successfully added and removed {test_ip} from {connector.name}"}


@router.post("/{connector_id}/sync")
async def sync_blocklist(
    connector_id: str,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(FirewallConnector).where(FirewallConnector.id == connector_id))
    connector = result.scalar_one_or_none()
    if not connector:
        raise HTTPException(status_code=404, detail="Firewall connector not found")

    instance = get_firewall_connector(connector)

    # Ensure firewall rule exists before syncing (for connectors that support it)
    rule_status = None
    if hasattr(instance, 'ensure_firewall_rule'):
        rule_result = await instance.ensure_firewall_rule()
        rule_status = "created" if rule_result.get("success") else f"failed: {rule_result.get('error', 'unknown')}"

    # Bans queued for every firewall get a row each first, so this Sync takes only
    # this firewall's and the others keep theirs...
    unassigned = (
        (
            await db.execute(
                select(FirewallBlocklist).where(
                    FirewallBlocklist.status == "pending", FirewallBlocklist.connector_id.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    if unassigned:
        enabled = (await db.execute(select(FirewallConnector).where(FirewallConnector.enabled == True))).scalars().all()
        await assign_to_firewalls(db, list(unassigned), list(enabled) or [connector])
        await db.commit()

    # ...then this firewall's pending entries...
    bl_result = await db.execute(
        select(FirewallBlocklist).where(
            FirewallBlocklist.status == "pending", FirewallBlocklist.connector_id == connector_id
        )
    )
    entries = list(bl_result.scalars().all())

    # ...plus every IP already blocked here in Ghostwire that this firewall doesn't
    # have yet. Without this, a firewall connected after IPs were blocked (or a
    # second firewall) started empty and Sync pushed nothing.
    have = {e.ip_address for e in entries} | set(
        (
            await db.execute(
                select(FirewallBlocklist.ip_address).where(
                    FirewallBlocklist.connector_id == connector_id,
                    FirewallBlocklist.status == "pushed",
                )
            )
        ).scalars()
    )
    actors = (
        (
            await db.execute(
                select(ThreatActor).where(ThreatActor.current_status.in_(["perm_blocked", "firewall_banned"]))
            )
        )
        .scalars()
        .all()
    )
    actor_by_ip = {a.ip_address: a for a in actors}
    for actor in actors:
        if actor.ip_address not in have:
            entry = FirewallBlocklist(
                threat_actor_id=actor.id,
                ip_address=actor.ip_address,
                connector_id=connector_id,
                status="pending",
            )
            db.add(entry)
            entries.append(entry)
            have.add(actor.ip_address)

    pushed = 0
    errors = 0
    skipped = 0
    now = datetime.now(UTC)

    to_push = []
    for entry in entries:
        if not is_bannable(entry.ip_address):
            entry.status = "skipped"
            entry.error_message = "Not a public address; never pushed to a firewall"
            skipped += 1
        else:
            to_push.append(entry)

    # Firewalls that take a batch (Cloudflare) get every IP in one request: one at a
    # time, a first Sync of a few hundred IPs outlasted the browser's request.
    add_many = getattr(instance, "add_many_to_blocklist", None)
    batch = await add_many([e.ip_address for e in to_push], "Ghostwire threat score block") if add_many else {}

    for entry in to_push:
        if add_many:
            success, error_msg = batch[entry.ip_address]
        else:
            success, error_msg = await instance.add_to_blocklist(entry.ip_address, "Ghostwire threat score block")
        if success:
            entry.status = "pushed"
            entry.pushed_at = now
            entry.connector_id = connector_id
            entry.error_message = None
            pushed += 1
            actor = actor_by_ip.get(entry.ip_address)
            if actor and actor.current_status != "firewall_banned":
                actor.current_status = "firewall_banned"
                actor.firewall_banned_at = now
                actor.updated_at = now
        else:
            entry.error_message = error_msg or "Push failed (unknown error)"
            errors += 1

    # Banned networks: Cloudflare matches on ASN, so its rule carries them too (network_ban).
    networks = None
    if connector.connector_type == "cloudflare":
        from app.services.network_ban import sync_connector

        # Commit the IP pushes first: sync_connector locks the connector row, and holding the
        # entries' row locks while waiting for it could deadlock with the push task.
        await db.commit()
        ok, detail, banned = await sync_connector(db, connector.id, force=True)
        networks = {"banned": banned, "synced": bool(ok), "detail": detail}

    connector.last_sync_at = datetime.now(UTC)
    await db.commit()
    await cache_delete_prefix("firewalls:")

    return {
        "pushed": pushed,
        "errors": errors,
        "skipped": skipped,
        "total": len(entries),
        "firewall_rule": rule_status,
        "networks": networks,
    }


@router.get("/blocklist/all", response_model=list[FirewallBlocklistResponse])
async def list_blocklist(
    status_filter: str | None = Query(None, alias="status"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """One row per banned IP, with where it stands on each firewall.

    The blocklist holds a row per IP per firewall, so the router and the Cloudflare WAF
    each record their own push. ``status`` filters IPs that have a row in that state;
    the IP's summary status is "pending" while any firewall still waits for it.
    """
    ips_query = select(FirewallBlocklist.ip_address).group_by(FirewallBlocklist.ip_address)
    if status_filter:
        ips_query = ips_query.where(FirewallBlocklist.status == status_filter)
    ips_query = (
        ips_query.order_by(func.max(FirewallBlocklist.pushed_at).desc().nulls_first(), FirewallBlocklist.ip_address)
        .offset(skip)
        .limit(limit)
    )
    ips = [row[0] for row in (await db.execute(ips_query)).all()]
    if not ips:
        return []

    rows = (
        await db.execute(
            select(FirewallBlocklist, FirewallConnector.name, FirewallConnector.connector_type)
            .outerjoin(FirewallConnector, FirewallConnector.id == FirewallBlocklist.connector_id)
            .where(FirewallBlocklist.ip_address.in_(ips))
        )
    ).all()

    rank = {"pending": 0, "pushed": 1}  # the row that best says where a firewall stands
    by_ip: dict[str, dict[str | None, tuple]] = {ip: {} for ip in ips}
    for entry, name, ctype in rows:
        current = by_ip[entry.ip_address].get(entry.connector_id)
        key = (rank.get(entry.status, 2) * -1, entry.pushed_at or datetime.min.replace(tzinfo=UTC))
        if current is None or key > current[0]:
            by_ip[entry.ip_address][entry.connector_id] = (key, entry, name, ctype)

    result = []
    for ip in ips:
        per_firewall = [v[1:] for v in by_ip[ip].values()]
        statuses = {e.status for e, _, _ in per_firewall}
        status = "pending" if "pending" in statuses else "pushed" if "pushed" in statuses else per_firewall[0][0].status
        lead = max(
            (e for e, _, _ in per_firewall if e.status == status),
            key=lambda e: e.pushed_at or datetime.min.replace(tzinfo=UTC),
        )
        result.append(
            FirewallBlocklistResponse(
                id=lead.id,
                threat_actor_id=lead.threat_actor_id,
                ip_address=ip,
                connector_id=lead.connector_id,
                pushed_at=max((e.pushed_at for e, _, _ in per_firewall if e.pushed_at), default=None),
                expires_at=lead.expires_at,
                status=status,
                error_message=next((e.error_message for e, _, _ in per_firewall if e.error_message), None),
                firewalls=[
                    FirewallBanStatus(
                        connector_id=e.connector_id,
                        connector_name=name,
                        connector_type=ctype,
                        status=e.status,
                        pushed_at=e.pushed_at,
                        error_message=e.error_message,
                    )
                    for e, name, ctype in sorted(per_firewall, key=lambda r: r[1] or "")
                ],
            )
        )
    return result


@router.post("/blocklist/deduplicate")
async def deduplicate_blocklist(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Remove duplicate rows, keeping the newest per IP per firewall.

    Each firewall keeps its own row for an IP: deduplicating by IP alone deleted the
    router's or the Cloudflare WAF's record of a ban the other also had.
    """
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")

    # Find IPs with more than one entry
    dup_query = (
        select(
            FirewallBlocklist.ip_address, FirewallBlocklist.connector_id, func.count(FirewallBlocklist.id).label("cnt")
        )
        .group_by(FirewallBlocklist.ip_address, FirewallBlocklist.connector_id)
        .having(func.count(FirewallBlocklist.id) > 1)
    )
    dup_result = await db.execute(dup_query)
    dups = [(row.ip_address, row.connector_id) for row in dup_result.all()]
    dup_ips = {ip for ip, _ in dups}

    removed = 0
    for ip, connector_id in dups:
        # Get this firewall's entries for this IP, ordered newest first
        same_firewall = (
            FirewallBlocklist.connector_id.is_(None)
            if connector_id is None
            else FirewallBlocklist.connector_id == connector_id
        )
        entries_result = await db.execute(
            select(FirewallBlocklist)
            .where(FirewallBlocklist.ip_address == ip, same_firewall)
            .order_by(FirewallBlocklist.pushed_at.desc().nullslast(), FirewallBlocklist.id.desc())
        )
        entries = entries_result.scalars().all()
        # Keep the first (newest), delete the rest
        for entry in entries[1:]:
            await db.delete(entry)
            removed += 1

    await db.commit()
    await cache_delete_prefix("firewalls:")
    return {"removed": removed, "duplicate_ips": len(dup_ips)}
