"""
Update service for checking and managing application and base image updates.

This service handles:
- Checking for new app versions via GitHub releases
- Checking for base image updates via Docker registry
- Requesting updates (forwarded to updater sidecar via Redis)
- Tracking update status and history
"""

import asyncio
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

import httpx
import semver
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.redis import get_redis
from app.core.version import APP_VERSION
from app.models.update import BaseImageVersion, UpdateHistory, UpdateSettings

logger = logging.getLogger(__name__)

# Update server configuration
GITHUB_API_URL = "https://api.github.com"
DEFAULT_GITHUB_REPO = "garethcheyne/ghostwire-proxy"

# Base images to track
BASE_IMAGES = {
    "api": {"image": "python", "tag": "3.12-slim"},
    "ui": {"image": "node", "tag": "20-alpine"},
    "nginx": {"image": "openresty/openresty", "tag": "1.25.3.1-alpine"},
    "postgres": {"image": "postgres", "tag": "16-alpine"},
    "redis": {"image": "redis", "tag": "7-alpine"},
}


# Full results of the last successful checks (the summary for the update banner is
# the "ghostwire:update_check" hash). Written by every live check (the background
# checker, POST /check-now, a forced GET); read by GET /check/app and
# /check/base-images so opening the Updates page doesn't call GitHub / Docker Hub.
APP_CHECK_KEY = "ghostwire:update_check:app"
IMAGES_CHECK_KEY = "ghostwire:update_check:base_images"
# Used when the update settings can't be read.
DEFAULT_CHECK_MAX_AGE = 6 * 3600


async def _cache_read(key: str, max_age: int) -> Any | None:
    """The stored result under ``key`` if it is younger than ``max_age`` seconds."""
    try:
        redis = await get_redis()
        raw = await redis.get(key)
        if not raw:
            return None
        data = json.loads(raw)
        checked_at = datetime.fromisoformat(data["checked_at"])
        if (datetime.now(UTC) - checked_at).total_seconds() > max_age:
            return None
        return data["result"]
    except Exception:
        logger.debug("Could not read %s", key, exc_info=True)
        return None


async def _cache_write(key: str, result: Any, ttl: int) -> None:
    try:
        redis = await get_redis()
        payload = {"checked_at": datetime.now(UTC).isoformat(), "result": result}
        await redis.set(key, json.dumps(payload), ex=max(int(ttl), 60))
    except Exception:
        logger.debug("Could not store %s", key, exc_info=True)


# CalVer pattern: YYYY.MM.DD.HHMM
_CALVER_RE = re.compile(r"^\d{4}\.\d{2}\.\d{2}\.\d{4}$")


def _is_calver(version: str) -> bool:
    return bool(_CALVER_RE.match(version))


def _parse_version_tuple(version: str) -> tuple:
    """Parse a version string into a comparable tuple.

    Supports both CalVer (2026.03.24.1430) and semver (1.2.3).
    """
    if _is_calver(version):
        return tuple(int(p) for p in version.split("."))
    try:
        v = semver.VersionInfo.parse(version)
        return (v.major, v.minor, v.patch)
    except ValueError:
        return (0,)


def _is_valid_version(tag: str) -> bool:
    """Check if a tag is a valid version (semver or CalVer)."""
    if _is_calver(tag):
        return True
    try:
        semver.VersionInfo.parse(tag)
        return True
    except ValueError:
        return False


class UpdateService:
    """Service for managing application updates."""

    def __init__(self):
        self._http_client: httpx.AsyncClient | None = None

    @property
    def http_client(self) -> httpx.AsyncClient:
        if self._http_client is None:
            self._http_client = httpx.AsyncClient(timeout=30.0, headers={"User-Agent": "Ghostwire-Proxy-Updater"})
        return self._http_client

    async def close(self):
        if self._http_client:
            await self._http_client.aclose()
            self._http_client = None

    # =========================================================================
    # VERSION CHECKING
    # =========================================================================

    async def check_for_app_updates(self, db: AsyncSession | None = None) -> dict:
        """
        Check for new application versions via GitHub releases.

        Returns dict with current version, latest version, and available updates.
        """
        result = {
            "current_version": APP_VERSION,
            "latest_version": None,
            "update_available": False,
            "releases": [],
            "error": None,
        }

        # Get GitHub repo from settings if available
        github_repo = DEFAULT_GITHUB_REPO
        if db:
            settings = await self.get_settings(db)
            if settings and settings.github_repo:
                github_repo = settings.github_repo

        try:
            url = f"{GITHUB_API_URL}/repos/{github_repo}/releases"
            response = await self.http_client.get(url, headers={"Accept": "application/vnd.github.v3+json"})

            if response.status_code == 200:
                releases = response.json()

                # Parse releases (last 10 non-draft, non-prerelease)
                for release in releases[:20]:
                    if release.get("draft"):
                        continue

                    tag = release.get("tag_name", "").lstrip("v")
                    is_prerelease = release.get("prerelease", False)

                    try:
                        # Validate version tag (semver or CalVer)
                        if not _is_valid_version(tag):
                            continue

                        result["releases"].append(
                            {
                                "version": tag,
                                "name": release.get("name") or f"v{tag}",
                                "published_at": release.get("published_at"),
                                "changelog": release.get("body"),
                                "html_url": release.get("html_url"),
                                "prerelease": is_prerelease,
                            }
                        )
                    except ValueError:
                        continue

                # Filter to stable releases for latest_version
                stable_releases = [r for r in result["releases"] if not r["prerelease"]]

                if stable_releases:
                    result["latest_version"] = stable_releases[0]["version"]

                    # Compare versions (supports both CalVer and semver)
                    try:
                        current = _parse_version_tuple(APP_VERSION)
                        latest = _parse_version_tuple(result["latest_version"])
                        result["update_available"] = latest > current
                    except Exception as e:
                        logger.warning(f"Version comparison failed: {e}")

            elif response.status_code == 404:
                result["error"] = f"Repository not found: {github_repo}"
            elif response.status_code == 403:
                result["error"] = "GitHub API rate limit exceeded"
            else:
                result["error"] = f"GitHub API error: {response.status_code}"

        except httpx.TimeoutException:
            result["error"] = "Connection to GitHub timed out"
        except Exception as e:
            logger.error(f"Failed to check for app updates: {e}")
            result["error"] = str(e)

        if not result["error"]:
            await _cache_write(APP_CHECK_KEY, result, await self._cache_ttl(db))
        return result

    async def check_for_base_image_updates(self, db: AsyncSession | None = None) -> list[dict]:
        """
        Check for base image updates using Docker registry API.

        All images are checked at once. Returns list of containers with their update
        status, and stores the registry answers for get_base_image_updates.
        """
        stored = await self._stored_digests(db)
        latest = await asyncio.gather(*(self._latest_digest(info) for info in BASE_IMAGES.values()))
        found = {c: lat for c, lat in zip(BASE_IMAGES, latest, strict=True)}
        if not any(err for _, err in latest):
            await _cache_write(
                IMAGES_CHECK_KEY,
                {c: {"latest_digest": d, "error": e} for c, (d, e) in found.items()},
                await self._cache_ttl(db),
            )
        return self._image_results(stored, found)

    async def get_base_image_updates(self, db: AsyncSession | None = None, *, force: bool = False) -> list[dict]:
        """Base image status from the last registry check when it is recent enough
        (the background checker refreshes it every check interval); live otherwise
        or when ``force``. Current digests always come from the database."""
        if not force:
            cached = await _cache_read(IMAGES_CHECK_KEY, await self._max_age(db))
            if cached is not None and set(cached) >= set(BASE_IMAGES):
                found = {c: (cached[c].get("latest_digest"), cached[c].get("error")) for c in BASE_IMAGES}
                return self._image_results(await self._stored_digests(db), found)
        return await self.check_for_base_image_updates(db)

    async def get_app_updates(self, db: AsyncSession | None = None, *, force: bool = False) -> dict:
        """App releases from the last GitHub check when it is recent enough; live
        otherwise or when ``force``."""
        if not force:
            cached = await _cache_read(APP_CHECK_KEY, await self._max_age(db))
            if cached is not None:
                # The running version may have changed since (an update was applied).
                cached["current_version"] = APP_VERSION
                if cached.get("latest_version"):
                    try:
                        cached["update_available"] = _parse_version_tuple(
                            cached["latest_version"]
                        ) > _parse_version_tuple(APP_VERSION)
                    except Exception:
                        logger.debug("Version comparison failed", exc_info=True)
                return cached
        return await self.check_for_app_updates(db)

    @staticmethod
    def _image_results(stored: dict[str, str | None], found: dict[str, tuple[str | None, str | None]]) -> list[dict]:
        results = []
        for container, image_info in BASE_IMAGES.items():
            current = stored.get(container)
            latest, error = found.get(container, (None, None))
            results.append(
                {
                    "container": container,
                    "image": f"{image_info['image']}:{image_info['tag']}",
                    "update_available": bool(current and latest and current != latest),
                    "current_digest": current,
                    "latest_digest": latest,
                    "error": error,
                }
            )
        return results

    async def _stored_digests(self, db: AsyncSession | None) -> dict[str, str | None]:
        if db is None:
            return {}
        try:
            rows = (await db.execute(select(BaseImageVersion.container_name, BaseImageVersion.current_digest))).all()
        except Exception as e:
            logger.error(f"Failed to read stored base image digests: {e}")
            return {}
        return {name: digest for name, digest in rows}

    async def _latest_digest(self, image_info: dict) -> tuple[str | None, str | None]:
        """(latest digest, error) for one image from Docker Hub."""
        image_name = image_info["image"]
        tag = image_info["tag"]
        # Parse namespace
        if "/" in image_name:
            namespace, name = image_name.split("/", 1)
        else:
            namespace = "library"
            name = image_name
        try:
            token = await self._get_docker_hub_token(namespace, name)
            if not token:
                return None, None
            return await self._get_image_digest(namespace, name, tag, token), None
        except Exception as e:
            logger.error(f"Failed to check base image {image_name}:{tag}: {e}")
            return None, str(e)

    async def _max_age(self, db: AsyncSession | None) -> int:
        """How old a stored check may be: the background check interval."""
        if db is not None:
            try:
                settings = await self.get_settings(db)
                if settings and settings.check_interval_hours:
                    return int(settings.check_interval_hours) * 3600
            except Exception:
                logger.debug("Could not read update settings", exc_info=True)
        return DEFAULT_CHECK_MAX_AGE

    async def _cache_ttl(self, db: AsyncSession | None) -> int:
        return 2 * await self._max_age(db)

    async def _get_docker_hub_token(self, namespace: str, name: str) -> str | None:
        """Get Docker Hub authentication token for image access."""
        try:
            url = f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{namespace}/{name}:pull"
            response = await self.http_client.get(url)
            if response.status_code == 200:
                return response.json().get("token")
        except Exception as e:
            logger.debug(f"Failed to get Docker Hub token: {e}")
        return None

    async def _get_image_digest(self, namespace: str, name: str, tag: str, token: str) -> str | None:
        """Get image manifest digest from Docker Hub."""
        try:
            url = f"https://registry-1.docker.io/v2/{namespace}/{name}/manifests/{tag}"
            response = await self.http_client.get(
                url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.docker.distribution.manifest.v2+json",
                },
            )
            if response.status_code == 200:
                return response.headers.get("Docker-Content-Digest")
        except Exception as e:
            logger.debug(f"Failed to get image digest: {e}")
        return None

    # =========================================================================
    # UPDATE ORCHESTRATION
    # =========================================================================

    async def request_app_update(
        self,
        db: AsyncSession,
        target_version: str,
        user_id: str,
    ) -> UpdateHistory:
        """
        Request an application update.

        Creates an update record and signals the updater sidecar via Redis.
        """
        # Validate version format
        try:
            semver.VersionInfo.parse(target_version)
        except ValueError:
            raise ValueError(f"Invalid version format: {target_version}") from None

        # Check if an update is already in progress
        in_progress = await db.execute(
            select(UpdateHistory).where(UpdateHistory.status.in_(["pending", "in_progress"]))
        )
        if in_progress.scalar_one_or_none():
            raise ValueError("An update is already in progress")

        # Create update record
        update = UpdateHistory(
            update_type="app",
            from_version=APP_VERSION,
            to_version=target_version,
            status="pending",
            initiated_by=user_id,
            progress_percent=0,
            progress_message="Update requested, waiting for updater service",
        )

        db.add(update)
        await db.commit()
        await db.refresh(update)

        # Signal the updater sidecar via Redis pub/sub
        try:
            redis = await get_redis()
            await redis.publish(
                "ghostwire:updates",
                json.dumps(
                    {
                        "action": "start_update",
                        "update_id": update.id,
                        "update_type": "app",
                        "target_version": target_version,
                    }
                ),
            )
            logger.info(f"Published app update request: {update.id}")
        except Exception as e:
            logger.error(f"Failed to publish update request: {e}")
            update.status = "failed"
            update.error_message = f"Failed to contact updater service: {e}"
            await db.commit()
            raise ValueError("Failed to contact updater service") from e

        return update

    async def request_base_image_update(
        self,
        db: AsyncSession,
        container_name: str,
        user_id: str,
    ) -> UpdateHistory:
        """
        Request a base image update for a specific container.
        """
        # Validate container name
        if container_name not in BASE_IMAGES:
            raise ValueError(f"Unknown container: {container_name}")

        # Check if an update is already in progress
        in_progress = await db.execute(
            select(UpdateHistory).where(UpdateHistory.status.in_(["pending", "in_progress"]))
        )
        if in_progress.scalar_one_or_none():
            raise ValueError("An update is already in progress")

        image_info = BASE_IMAGES[container_name]
        image_str = f"{image_info['image']}:{image_info['tag']}"

        # Create update record
        update = UpdateHistory(
            update_type="base_image",
            container_name=container_name,
            from_version=image_str,
            status="pending",
            initiated_by=user_id,
            progress_percent=0,
            progress_message="Base image update requested",
        )

        db.add(update)
        await db.commit()
        await db.refresh(update)

        # Signal the updater sidecar
        try:
            redis = await get_redis()
            await redis.publish(
                "ghostwire:updates",
                json.dumps(
                    {
                        "action": "start_update",
                        "update_id": update.id,
                        "update_type": "base_image",
                        "container_name": container_name,
                    }
                ),
            )
            logger.info(f"Published base image update request: {update.id}")
        except Exception as e:
            logger.error(f"Failed to publish update request: {e}")
            update.status = "failed"
            update.error_message = f"Failed to contact updater service: {e}"
            await db.commit()
            raise ValueError("Failed to contact updater service") from e

        return update

    async def get_update_status(self, db: AsyncSession, update_id: str) -> UpdateHistory | None:
        """Get current status of an update."""
        # First check Redis for real-time status
        try:
            redis = await get_redis()
            status_data = await redis.hgetall(f"update:{update_id}")
            if status_data:
                # Update database with latest status
                result = await db.execute(select(UpdateHistory).where(UpdateHistory.id == update_id))
                update = result.scalar_one_or_none()
                if update:
                    if "status" in status_data:
                        update.status = status_data["status"]
                    if "progress_percent" in status_data:
                        update.progress_percent = int(status_data["progress_percent"])
                    if "progress_message" in status_data:
                        update.progress_message = status_data["progress_message"]
                    if "error_message" in status_data:
                        update.error_message = status_data["error_message"]
                    if status_data.get("status") in ["completed", "failed"]:
                        update.completed_at = datetime.now(UTC)
                    await db.commit()
                    return update
        except Exception as e:
            logger.debug(f"Could not fetch real-time status: {e}")

        # Fallback to database
        result = await db.execute(select(UpdateHistory).where(UpdateHistory.id == update_id))
        return result.scalar_one_or_none()

    async def get_update_history(self, db: AsyncSession, limit: int = 20) -> list[UpdateHistory]:
        """Get update history."""
        result = await db.execute(select(UpdateHistory).order_by(desc(UpdateHistory.started_at)).limit(limit))
        return list(result.scalars().all())

    async def request_rollback(
        self,
        db: AsyncSession,
        update_id: str,
        user_id: str,
    ) -> UpdateHistory:
        """
        Request rollback of a completed update.
        """
        # Get original update
        result = await db.execute(select(UpdateHistory).where(UpdateHistory.id == update_id))
        original = result.scalar_one_or_none()

        if not original:
            raise ValueError(f"Update not found: {update_id}")

        if original.status != "completed":
            raise ValueError("Can only rollback completed updates")

        if not original.can_rollback:
            raise ValueError("This update cannot be rolled back")

        if original.rollback_performed:
            raise ValueError("Rollback already performed for this update")

        if not original.backup_id:
            raise ValueError("No backup available for rollback")

        # Create rollback record
        rollback = UpdateHistory(
            update_type=f"{original.update_type}_rollback",
            from_version=original.to_version,
            to_version=original.from_version,
            container_name=original.container_name,
            status="pending",
            initiated_by=user_id,
            backup_id=original.backup_id,
            progress_message="Rollback requested",
        )

        db.add(rollback)

        # Mark original update as rolled back
        original.rollback_performed = True

        await db.commit()
        await db.refresh(rollback)

        # Signal rollback
        try:
            redis = await get_redis()
            await redis.publish(
                "ghostwire:updates",
                json.dumps(
                    {
                        "action": "rollback",
                        "update_id": rollback.id,
                        "original_update_id": update_id,
                        "backup_id": original.backup_id,
                    }
                ),
            )
            logger.info(f"Published rollback request: {rollback.id}")
        except Exception as e:
            logger.error(f"Failed to publish rollback request: {e}")
            rollback.status = "failed"
            rollback.error_message = f"Failed to contact updater service: {e}"
            await db.commit()
            raise ValueError("Failed to contact updater service") from e

        return rollback

    # =========================================================================
    # SETTINGS
    # =========================================================================

    async def get_settings(self, db: AsyncSession) -> UpdateSettings:
        """Get update settings, creating default if not exists."""
        result = await db.execute(select(UpdateSettings).order_by(UpdateSettings.updated_at.desc()).limit(1))
        settings = result.scalar_one_or_none()

        if not settings:
            settings = UpdateSettings()
            db.add(settings)
            await db.commit()
            await db.refresh(settings)

        return settings

    async def update_settings(self, db: AsyncSession, **kwargs) -> UpdateSettings:
        """Update settings."""
        settings = await self.get_settings(db)

        for key, value in kwargs.items():
            if hasattr(settings, key) and value is not None:
                setattr(settings, key, value)

        settings.updated_at = datetime.now(UTC)
        await db.commit()
        await db.refresh(settings)

        return settings


# Global service instance
update_service = UpdateService()
