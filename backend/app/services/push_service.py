"""
Simple Push Notification Service

Easy-to-use interface for sending Web Push notifications.

Usage:
    from app.services.push_service import push_service

    # Send to all users
    await push_service.notify_all(
        title="Security Alert",
        body="Threat detected from IP 1.2.3.4",
        notification_type="threat",
        data={"threat_id": "abc123", "ip": "1.2.3.4"}
    )

    # Send to specific user
    await push_service.notify_user(
        user_id="user-uuid",
        title="Update Available",
        body="Version 1.1.0 is ready to install",
        notification_type="update"
    )

    # Pre-built notification types
    await push_service.notify_threat_detected(ip="1.2.3.4", threat_type="SQL Injection")
    await push_service.notify_update_available(version="1.1.0")
    await push_service.notify_certificate_expiring(domain="example.com", days=7)
    await push_service.notify_under_attack(attack_type="DDoS", requests_per_minute=10000)
"""

import asyncio
import json
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import AsyncSessionLocal
from app.models.alert import PushSubscription

logger = logging.getLogger(__name__)

# How long the push service keeps trying to deliver a notification the device can't take yet
# (asleep, offline). pywebpush's default is 0: delivered now or dropped, which loses alerts.
URGENT_TTL_SECONDS = 6 * 3600  # an attack alert is stale after a few hours
NORMAL_TTL_SECONDS = 24 * 3600


class PushService:
    """Service for sending Web Push notifications."""

    def __init__(self):
        self._webpush = None

    @property
    def webpush(self):
        """Lazy load webpush to avoid import errors if not installed."""
        if self._webpush is None:
            try:
                from pywebpush import webpush

                self._webpush = webpush
            except ImportError:
                logger.warning("pywebpush not installed - push notifications disabled")
        return self._webpush

    def is_configured(self) -> bool:
        """Check if VAPID keys are configured."""
        return bool(settings.vapid_public_key and settings.vapid_private_key)

    async def _get_subscriptions(self, db: AsyncSession, user_id: str | None = None) -> list[PushSubscription]:
        """Get push subscriptions from database."""
        query = select(PushSubscription)
        if user_id:
            query = query.where(PushSubscription.user_id == user_id)
        result = await db.execute(query)
        return list(result.scalars().all())

    async def _send_to_subscription(self, subscription: PushSubscription, payload: dict, urgent: bool = False) -> bool:
        """Send notification to a single subscription.

        urgent: the Web Push `Urgency: high` header, which tells the push service (Apple's for an
        iPhone) to deliver at once even when the device is saving power. It can't make an iPhone
        show the alert through a Focus mode: web apps can't send Time Sensitive notifications.
        """
        if not self.webpush or not self.is_configured():
            return False

        try:
            # pywebpush is blocking HTTP to Apple's or Google's push service: off the event loop,
            # or every request the API is serving waits for it.
            await asyncio.to_thread(
                self.webpush,
                subscription_info={
                    "endpoint": subscription.endpoint,
                    "keys": {
                        "p256dh": subscription.p256dh_key,
                        "auth": subscription.auth_key,
                    },
                },
                data=json.dumps(payload),
                vapid_private_key=settings.vapid_private_key,
                vapid_claims={"sub": settings.vapid_email},
                ttl=URGENT_TTL_SECONDS if urgent else NORMAL_TTL_SECONDS,
                headers={"Urgency": "high" if urgent else "normal"},
            )
            return True

        except Exception as e:
            error_str = str(e)
            # 410 Gone or 404 Not Found = subscription expired
            if "410" in error_str or "404" in error_str:
                logger.info(f"Subscription expired: {subscription.id}")
                # Mark for cleanup (don't delete here to avoid session issues)
            else:
                logger.error(f"Push failed: {e}")
            return False

    async def notify_all(
        self,
        title: str,
        body: str,
        notification_type: str = "general",
        data: dict | None = None,
        actions: list[dict] | None = None,
        require_interaction: bool = False,
        db: AsyncSession | None = None,
        exclude_user_ids: set | None = None,
        urgent: bool = False,
    ) -> dict:
        """
        Send notification to all subscribed users.

        Args:
            title: Notification title
            body: Notification body text
            notification_type: Type for routing (threat, update, certificate, backup, etc.)
            data: Additional data to include
            actions: Action buttons (e.g., [{"action": "view", "title": "View Details"}])
            require_interaction: Keep notification visible until user interacts
            db: Optional database session (creates one if not provided)
            exclude_user_ids: Users whose devices are skipped (they turned the type off)
            urgent: Deliver at once (Web Push Urgency: high); for security alerts

        Returns:
            {"sent": N, "failed": N, "total": N}
        """
        if not self.is_configured():
            logger.warning("VAPID keys not configured - skipping push notifications")
            return {"sent": 0, "failed": 0, "total": 0, "error": "VAPID keys not configured"}

        payload = {
            "title": title,
            "body": body,
            "icon": "/icons/icon-192x192.png",
            "badge": "/icons/icon-96x96.png",
            "tag": f"ghostwire-{notification_type}",
            "data": {
                "type": notification_type,
                **(data or {}),
            },
            "requireInteraction": require_interaction,
        }

        if actions:
            payload["actions"] = actions

        # Read the subscriptions, then give the connection back before sending: a push takes a
        # network round trip per device, and during an attack dozens are under way at once.
        if db is None:
            async with AsyncSessionLocal() as own:
                subscriptions = await self._get_subscriptions(own)
        else:
            subscriptions = await self._get_subscriptions(db)
        if exclude_user_ids:
            subscriptions = [s for s in subscriptions if s.user_id not in exclude_user_ids]

        results = await asyncio.gather(
            *(self._send_to_subscription(sub, payload, urgent=urgent) for sub in subscriptions)
        )
        sent = sum(1 for ok in results if ok)
        return {"sent": sent, "failed": len(results) - sent, "total": len(subscriptions)}

    async def notify_user(
        self,
        user_id: str,
        title: str,
        body: str,
        notification_type: str = "general",
        data: dict | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Send notification to a specific user."""
        if not self.is_configured():
            return {"sent": 0, "failed": 0, "total": 0, "error": "VAPID keys not configured"}

        payload = {
            "title": title,
            "body": body,
            "icon": "/icons/icon-192x192.png",
            "badge": "/icons/icon-96x96.png",
            "tag": f"ghostwire-{notification_type}",
            "data": {
                "type": notification_type,
                **(data or {}),
            },
        }

        # As notify_all: the connection goes back before the sends.
        if db is None:
            async with AsyncSessionLocal() as own:
                subscriptions = await self._get_subscriptions(own, user_id)
        else:
            subscriptions = await self._get_subscriptions(db, user_id)

        results = await asyncio.gather(*(self._send_to_subscription(sub, payload) for sub in subscriptions))
        sent = sum(1 for ok in results if ok)
        return {"sent": sent, "failed": len(results) - sent, "total": len(subscriptions)}

    # =========================================================================
    # PRE-BUILT NOTIFICATION TYPES
    # =========================================================================

    async def notify_threat_detected(
        self,
        ip: str,
        threat_type: str,
        severity: str = "high",
        threat_id: str | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about a detected threat."""
        return await self.notify_all(
            title=f"Threat Detected - {severity.upper()}",
            body=f"{threat_type} from {ip}",
            notification_type="threat",
            data={
                "ip": ip,
                "threat_type": threat_type,
                "severity": severity,
                "threat_id": threat_id,
            },
            actions=[
                {"action": "view", "title": "View Details"},
                {"action": "block", "title": "Block IP"},
            ],
            require_interaction=severity in ["high", "critical"],
            db=db,
        )

    async def notify_under_attack(
        self,
        attack_type: str,
        requests_per_minute: int,
        source_ips: list[str] | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about an ongoing attack."""
        return await self.notify_all(
            title="UNDER ATTACK",
            body=f"{attack_type} - {requests_per_minute:,} requests/min",
            notification_type="attack",
            data={
                "attack_type": attack_type,
                "requests_per_minute": requests_per_minute,
                "source_ips": source_ips,
            },
            actions=[
                {"action": "view", "title": "View Dashboard"},
            ],
            require_interaction=True,
            db=db,
        )

    async def notify_host_down(
        self,
        domain: str,
        upstream: str,
        error: str | None = None,
        host_id: str | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify that a proxy host's upstream stopped responding."""
        body = f"{upstream} is not responding"
        if error:
            body += f" ({error})"

        return await self.notify_all(
            title=f"Host Down - {domain}",
            body=body,
            notification_type="host_down",
            data={
                "domain": domain,
                "upstream": upstream,
                "error": error,
                "host_id": host_id,
            },
            actions=[
                {"action": "view", "title": "View Host"},
            ],
            # An outage should stay on screen until it is acknowledged.
            require_interaction=True,
            db=db,
        )

    async def notify_host_recovered(
        self,
        domain: str,
        upstream: str,
        downtime: str | None = None,
        host_id: str | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify that a previously-down proxy host is answering again."""
        body = f"{upstream} is responding again"
        if downtime:
            body += f" (down for {downtime})"

        return await self.notify_all(
            title=f"Host Recovered - {domain}",
            body=body,
            notification_type="host_up",
            data={
                "domain": domain,
                "upstream": upstream,
                "downtime": downtime,
                "host_id": host_id,
            },
            db=db,
        )

    async def notify_ip_blocked(
        self,
        ip: str,
        reason: str,
        duration: str | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about a blocked IP."""
        body = f"Blocked {ip}: {reason}"
        if duration:
            body += f" ({duration})"

        return await self.notify_all(
            title="IP Blocked",
            body=body,
            notification_type="firewall",
            data={"ip": ip, "reason": reason, "duration": duration},
            db=db,
        )

    async def notify_update_available(
        self,
        version: str,
        release_notes_url: str | None = None,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about an available update."""
        return await self.notify_all(
            title="Update Available",
            body=f"Version {version} is ready to install",
            notification_type="update",
            data={
                "version": version,
                "url": "/dashboard/settings/updates",
                "release_notes_url": release_notes_url,
            },
            actions=[
                {"action": "update", "title": "Update Now"},
                {"action": "dismiss", "title": "Later"},
            ],
            db=db,
        )

    async def notify_update_completed(
        self,
        version: str,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about a completed update."""
        return await self.notify_all(
            title="Update Complete",
            body=f"Successfully updated to version {version}",
            notification_type="update",
            data={"version": version},
            db=db,
        )

    async def notify_certificate_expiring(
        self,
        domain: str,
        days: int,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about an expiring certificate."""
        return await self.notify_all(
            title="Certificate Expiring",
            body=f"{domain} expires in {days} days",
            notification_type="certificate",
            data={"domain": domain, "days": days},
            actions=[
                {"action": "view", "title": "View Certificates"},
            ],
            require_interaction=days <= 7,
            db=db,
        )

    async def notify_backup_completed(
        self,
        backup_id: str,
        size_mb: float,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about a completed backup."""
        return await self.notify_all(
            title="Backup Complete",
            body=f"Backup created ({size_mb:.1f} MB)",
            notification_type="backup",
            data={"backup_id": backup_id, "size_mb": size_mb},
            db=db,
        )

    async def notify_backup_failed(
        self,
        error: str,
        db: AsyncSession | None = None,
    ) -> dict:
        """Notify about a failed backup."""
        return await self.notify_all(
            title="Backup Failed",
            body=error[:100],
            notification_type="backup",
            data={"error": error},
            require_interaction=True,
            db=db,
        )


# Global service instance
push_service = PushService()
