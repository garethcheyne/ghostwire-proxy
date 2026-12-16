"""Update management API endpoints."""

import json
import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_admin_user, get_current_user
from app.core.database import get_db
from app.core.redis import get_redis
from app.models.user import User
from app.services.update_service import update_service

logger = logging.getLogger(__name__)

router = APIRouter()


# ============================================================================
# SCHEMAS
# ============================================================================


class AppVersionInfo(BaseModel):
    """Information about a single app version/release."""

    version: str
    name: str | None = None
    published_at: str | None = None
    changelog: str | None = None
    html_url: str | None = None
    prerelease: bool = False


class CheckAppUpdatesResponse(BaseModel):
    """Response for app update check."""

    current_version: str
    latest_version: str | None = None
    update_available: bool
    releases: list[AppVersionInfo]
    error: str | None = None


class BaseImageInfo(BaseModel):
    """Information about a container's base image."""

    container: str
    image: str
    update_available: bool
    current_digest: str | None = None
    latest_digest: str | None = None
    error: str | None = None


class StartAppUpdateRequest(BaseModel):
    """Request to start an app update."""

    target_version: str = Field(..., description="Target version to update to")


class StartBaseImageUpdateRequest(BaseModel):
    """Request to start a base image update."""

    container_name: str = Field(..., description="Container to update: api, ui, nginx, postgres, redis")


class UpdateStatusResponse(BaseModel):
    """Response for update status."""

    id: str
    update_type: str
    from_version: str | None = None
    to_version: str | None = None
    container_name: str | None = None
    status: str
    progress_percent: int
    progress_message: str | None = None
    error_message: str | None = None
    can_rollback: bool
    rollback_performed: bool = False
    backup_id: str | None = None
    started_at: datetime
    completed_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class UpdateSettingsResponse(BaseModel):
    """Response for update settings."""

    auto_check_enabled: bool
    check_interval_hours: int
    notify_app_updates: bool
    notify_security_updates: bool
    notify_base_image_updates: bool
    auto_update_security: bool
    update_channel: str
    github_repo: str

    model_config = ConfigDict(from_attributes=True)


class UpdateSettingsUpdate(BaseModel):
    """Request to update settings."""

    auto_check_enabled: bool | None = None
    check_interval_hours: int | None = Field(None, ge=1, le=168)
    notify_app_updates: bool | None = None
    notify_security_updates: bool | None = None
    notify_base_image_updates: bool | None = None
    auto_update_security: bool | None = None
    update_channel: str | None = Field(None, pattern="^(stable|beta|edge)$")
    github_repo: str | None = None


# ============================================================================
# ENDPOINTS
# ============================================================================


@router.get("/check/app", response_model=CheckAppUpdatesResponse)
async def check_app_updates(
    force: bool = Query(False, description="Ask GitHub now instead of using the last check"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Check for available application updates.

    Served from the last GitHub check (the background checker repeats it every
    check interval); queries GitHub live when that is missing, stale or ``force``.
    """
    result = await update_service.get_app_updates(db, force=force)
    return CheckAppUpdatesResponse(**result)


@router.get("/check/base-images", response_model=list[BaseImageInfo])
async def check_base_image_updates(
    force: bool = Query(False, description="Ask Docker Hub now instead of using the last check"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Check for available base image updates.

    Served from the last registry check when recent; queries Docker Hub (all
    images at once) when that is missing, stale or ``force``.
    """
    results = await update_service.get_base_image_updates(db, force=force)
    return [BaseImageInfo(**r) for r in results]


@router.post("/app", response_model=UpdateStatusResponse)
async def start_app_update(
    request_body: StartAppUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Start an application update.

    This triggers the updater sidecar to:
    1. Create a pre-update backup
    2. Pull the specified version from git
    3. Rebuild container images
    4. Run database migrations
    5. Restart containers in order
    6. Verify health checks
    """
    try:
        update = await update_service.request_app_update(
            db=db,
            target_version=request_body.target_version,
            user_id=current_user.id,
        )
        return UpdateStatusResponse.model_validate(update)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.post("/base-image", response_model=UpdateStatusResponse)
async def start_base_image_update(
    request_body: StartBaseImageUpdateRequest,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Start a base image update for a specific container.

    Updates the base image (Alpine, Python, Node.js, etc.)
    for the specified container. This pulls the latest version
    of the base image and rebuilds the container.
    """
    try:
        update = await update_service.request_base_image_update(
            db=db,
            container_name=request_body.container_name,
            user_id=current_user.id,
        )
        return UpdateStatusResponse.model_validate(update)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.get("/status/{update_id}", response_model=UpdateStatusResponse)
async def get_update_status(
    update_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Get the current status of an update operation.

    Polls both Redis (for real-time status) and database.
    """
    update = await update_service.get_update_status(db, update_id)
    if not update:
        raise HTTPException(status_code=404, detail="Update not found")

    return UpdateStatusResponse.model_validate(update)


@router.get("/history", response_model=list[UpdateStatusResponse])
async def get_update_history(
    limit: int = 20,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Get update history.

    Returns the most recent updates, newest first.
    """
    updates = await update_service.get_update_history(db, limit=limit)
    return [UpdateStatusResponse.model_validate(u) for u in updates]


@router.post("/rollback/{update_id}", response_model=UpdateStatusResponse)
async def rollback_update(
    update_id: str,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Rollback a completed update.

    Restores from the pre-update backup and reverts
    to the previous version. Only works for updates
    that have a backup and haven't been rolled back yet.
    """
    try:
        rollback = await update_service.request_rollback(
            db=db,
            update_id=update_id,
            user_id=current_user.id,
        )
        return UpdateStatusResponse.model_validate(rollback)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e


@router.get("/settings", response_model=UpdateSettingsResponse)
async def get_update_settings(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Get update settings."""
    settings = await update_service.get_settings(db)
    return UpdateSettingsResponse.model_validate(settings)


@router.put("/settings", response_model=UpdateSettingsResponse)
async def update_settings(
    settings_update: UpdateSettingsUpdate,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """Update settings."""
    settings = await update_service.update_settings(db=db, **settings_update.model_dump(exclude_none=True))
    return UpdateSettingsResponse.model_validate(settings)


@router.get("/available")
async def get_available_updates(
    current_user: User = Depends(get_current_user),
):
    """
    Lightweight endpoint for the frontend to poll.

    Reads cached update check results from Redis — no external API calls.
    Designed to be called frequently (e.g. on every page load).
    """
    try:
        redis = await get_redis()
        data = await redis.hgetall("ghostwire:update_check")
    except Exception:
        data = {}

    if not data:
        return {
            "checked": False,
            "app_update_available": False,
            "app_latest_version": None,
            "app_current_version": None,
            "base_image_updates": 0,
            "base_image_details": [],
            "checked_at": None,
        }

    return {
        "checked": True,
        "app_update_available": data.get("app_update_available") == "True",
        "app_latest_version": data.get("app_latest_version") or None,
        "app_current_version": data.get("app_current_version") or None,
        "base_image_updates": int(data.get("base_image_updates", "0")),
        "base_image_details": json.loads(data.get("base_image_details", "[]")),
        "checked_at": data.get("checked_at"),
    }


@router.post("/check-now")
async def check_now(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Force an immediate update check (app + base images).

    Calls GitHub and Docker Hub APIs, caches results in Redis.
    """

    from app.core.version import APP_VERSION

    app_result = await update_service.check_for_app_updates(db)
    base_results = await update_service.check_for_base_image_updates(db)
    base_updates = [r for r in base_results if r.get("update_available")]

    now = datetime.now(UTC)

    # Cache in Redis
    try:
        redis = await get_redis()
        cache = {
            "checked_at": now.isoformat(),
            "app_update_available": str(app_result.get("update_available", False)),
            "app_latest_version": app_result.get("latest_version") or "",
            "app_current_version": app_result.get("current_version", APP_VERSION),
            "base_image_updates": str(len(base_updates)),
            "base_image_details": json.dumps(
                [{"container": r["container"], "image": r["image"]} for r in base_updates]
            ),
        }
        await redis.hset("ghostwire:update_check", mapping=cache)

        update_settings = await update_service.get_settings(db)
        await redis.expire("ghostwire:update_check", update_settings.check_interval_hours * 7200)
    except Exception:
        logger.warning("Could not cache the update check result in Redis", exc_info=True)

    # Update last_check
    update_settings = await update_service.get_settings(db)
    update_settings.last_check = now
    await db.commit()

    return {
        "app": app_result,
        "base_images": base_results,
        "base_image_updates_count": len(base_updates),
    }


# ============================================================================
# CVE MITIGATIONS (cve/README.md)
# ============================================================================
# The upgrade script turns these on and off as advisories in cve/ open and close; these routes let an
# admin see them, and override one by hand (audit-logged with their user).


class CveMitigationUpdate(BaseModel):
    active: bool
    cves: list[str] = []


@router.get("/cve/mitigations")
async def list_cve_mitigations(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    from app.services import cve_mitigation_service

    active = await cve_mitigation_service.active_mitigations(db)
    return {"active": sorted(active), "available": cve_mitigation_service.MITIGATIONS}


@router.put("/cve/mitigations/{name}")
async def set_cve_mitigation(
    name: str,
    data: CveMitigationUpdate,
    request: Request,
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    from app.core.utils import get_client_ip
    from app.services import cve_mitigation_service

    if name not in cve_mitigation_service.MITIGATIONS:
        raise HTTPException(status_code=404, detail=f"Unknown mitigation {name!r}")
    ok, message = await cve_mitigation_service.set_mitigation(
        db,
        name,
        data.active,
        data.cves,
        source=f"admin {current_user.email}",
        user_id=current_user.id,
        ip_address=get_client_ip(request),
    )
    if not ok:
        raise HTTPException(status_code=409, detail=message)
    return {"name": name, "active": data.active, "message": message}


@router.get("/cve")
async def get_cve_status(
    current_user: User = Depends(get_current_admin_user),
    db: AsyncSession = Depends(get_db),
):
    """The upgrade script's last CVE report, with the mitigations as they are now."""
    from app.services import cve_mitigation_service

    report, error = await cve_mitigation_service.last_report()
    active = await cve_mitigation_service.active_mitigations(db)
    return {
        "report": report,
        "error": error,
        "active_mitigations": sorted(active),
        "available_mitigations": cve_mitigation_service.MITIGATIONS,
    }
