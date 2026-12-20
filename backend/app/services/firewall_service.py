"""Firewall bans: which firewalls get which IPs, the push queue, and syncing.

The connectors that talk to each kind of firewall are in app/services/firewalls/."""

import asyncio
import ipaddress
import logging
from datetime import UTC, datetime

from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.services.firewalls import (  # noqa: F401  re-exported: callers import them from here
    CLOUDFLARE_API,
    BaseFirewallConnector,
    CloudflareConnector,
    OPNsenseConnector,
    PfSenseConnector,
    RouterOSConnector,
    UniFiConnector,
    get_connector,
)

logger = logging.getLogger(__name__)

# Automatic bans reach the firewall as they happen. Code that queues a "pending"
# blocklist entry marks its session with PUSH_REQUESTED; once that session commits,
# the firewall-push task (app/background/security.py) wakes and pushes it. Waking at commit, not at
# queue time, means the task never looks before the entry is there to find.
PUSH_REQUESTED = "firewall_push_requested"
_push_wanted = asyncio.Event()

# A firewall that refuses this many pushes in a row is left alone until the next
# pass, so an unreachable router (20 s timeout each) doesn't stall a pass for every IP.
MAX_FAILURES_PER_PASS = 3


def request_push() -> None:
    """Wake the firewall-push task now instead of at its next once-a-minute pass."""
    _push_wanted.set()


async def wait_for_push_request(timeout: float) -> bool:
    """Sleep until a push is requested or ``timeout`` seconds pass; True if requested."""
    try:
        await asyncio.wait_for(_push_wanted.wait(), timeout)
        requested = True
    except TimeoutError:
        requested = False
    # Cleared before the pass runs, so a ban committed during the pass wakes the next one.
    _push_wanted.clear()
    return requested


@event.listens_for(Session, "after_commit")
def _push_after_commit(session: Session) -> None:
    if session.info.pop(PUSH_REQUESTED, False):
        request_push()


@event.listens_for(Session, "after_rollback")
def _forget_push_on_rollback(session: Session) -> None:
    session.info.pop(PUSH_REQUESTED, None)


def is_bannable(ip: str) -> bool:
    """Whether ``ip`` may go on a firewall blocklist: only publicly routable addresses.

    LAN clients reaching the proxy through NAT loopback all arrive as the gateway
    (192.168.0.1 here), so the gateway collects threat events from your own scans
    and tools. Pushing it, or any private/loopback address, to the firewall would
    cut the LAN off.
    """
    try:
        return ipaddress.ip_address(ip.strip()).is_global
    except ValueError:
        return False


async def remove_everywhere(db: AsyncSession, ip: str) -> int:
    """Take ``ip`` off every enabled firewall it was pushed to; returns how many it left."""
    rows = (
        await db.execute(
            select(FirewallBlocklist, FirewallConnector)
            .join(FirewallConnector, FirewallConnector.id == FirewallBlocklist.connector_id)
            .where(
                FirewallBlocklist.ip_address == ip,
                FirewallBlocklist.status == "pushed",
                FirewallConnector.enabled == True,
            )
        )
    ).all()
    removed = 0
    for entry, connector in rows:
        try:
            ok = await get_connector(connector).remove_from_blocklist(ip)
        except Exception as e:
            ok = False
            entry.error_message = f"{connector.name}: {e}"[:500]
        if ok:
            entry.status = "removed"
            entry.error_message = None
            removed += 1
        elif not entry.error_message:
            entry.error_message = f"Removing from {connector.name} failed"
    # Pending entries for the IP must not be pushed later.
    for entry in (
        await db.execute(
            select(FirewallBlocklist).where(FirewallBlocklist.ip_address == ip, FirewallBlocklist.status == "pending")
        )
    ).scalars():
        entry.status = "removed"
    return removed


async def assign_to_firewalls(
    db: AsyncSession, pending: list[FirewallBlocklist], connectors: list[FirewallConnector]
) -> list[FirewallBlocklist]:
    """Give each firewall its own row for a ban that names none; returns the rows to push.

    A ban the threat system queues is for every firewall. Split into a row per firewall,
    each is pushed, retried and unblocked (remove_everywhere) on its own, and the
    blocklist records where the ban stands on the router, the Cloudflare WAF and so on.
    """
    pending = list(pending)
    for entry in [e for e in pending if e.connector_id is None]:
        on = set(
            (
                await db.execute(
                    select(FirewallBlocklist.connector_id).where(
                        FirewallBlocklist.ip_address == entry.ip_address,
                        FirewallBlocklist.status.in_(["pending", "pushed"]),
                        FirewallBlocklist.connector_id.is_not(None),
                    )
                )
            ).scalars()
        )
        missing = [c for c in connectors if c.id not in on]
        if not missing:
            entry.status = "skipped"
            entry.error_message = "Already on every firewall"
            pending.remove(entry)
            continue
        entry.connector_id = missing[0].id
        for connector in missing[1:]:
            row = FirewallBlocklist(
                threat_actor_id=entry.threat_actor_id,
                ip_address=entry.ip_address,
                connector_id=connector.id,
                status="pending",
            )
            db.add(row)
            pending.append(row)
    return pending


async def sync_blocklist(db: AsyncSession, connector_id: str | None = None, notify: bool = True) -> dict:
    """Push pending blocklist entries to every enabled firewall.

    The firewall-push task (app/background/security.py) runs this whenever an automatic ban is committed
    and once a minute, with ``notify=False``: the ban itself already sent its push
    notification, so a second one per IP would only repeat it.

    Each entry is committed as soon as it is pushed, so the UI shows it straight away
    and a pass that is cut short keeps what it did. A firewall that fails
    MAX_FAILURES_PER_PASS pushes in a row is skipped for the rest of the pass; its
    entries stay pending for the next one.

    A ban the threat system queues names no firewall: it is for all of them. Each
    enabled firewall gets its own row for it first, so each is pushed, retried and
    later unblocked (remove_everywhere) on its own; one row shared by two firewalls
    recorded only the last, and an unblock left the IP on the other.
    """
    query = select(FirewallBlocklist).where(FirewallBlocklist.status == "pending").order_by(FirewallBlocklist.id)
    if connector_id:
        query = query.where(FirewallBlocklist.connector_id == connector_id)
    pending = list((await db.execute(query)).scalars().all())
    if not pending:
        return {"synced": 0, "failed": 0}

    conn_query = select(FirewallConnector).where(FirewallConnector.enabled == True)
    if connector_id:
        conn_query = conn_query.where(FirewallConnector.id == connector_id)
    connectors = (await db.execute(conn_query)).scalars().all()
    if not connectors:
        return {"synced": 0, "failed": 0}
    by_id = {c.id: c for c in connectors}

    pending = await assign_to_firewalls(db, pending, connectors)
    await db.commit()

    synced = 0
    failed = 0
    failures_in_a_row = dict.fromkeys(by_id, 0)
    instances: dict[str, BaseFirewallConnector] = {}

    for entry in pending:
        connector = by_id.get(entry.connector_id)
        if connector is None or failures_in_a_row[connector.id] >= MAX_FAILURES_PER_PASS:
            continue  # its firewall is turned off, or not answering this pass
        if not is_bannable(entry.ip_address):
            entry.status = "skipped"
            entry.error_message = "Not a public address; never pushed to a firewall"
            await db.commit()
            continue
        try:
            instance = instances.setdefault(connector.id, get_connector(connector))
            success, response_msg = await instance.add_to_blocklist(entry.ip_address, "Ghostwire threat score block")
        except Exception as e:
            success, response_msg = False, f"{connector.name}: {e}"
        entry.raw_response = response_msg  # Always store vendor response
        if success:
            now = datetime.now(UTC)
            entry.status = "pushed"
            entry.pushed_at = now
            entry.error_message = None
            connector.last_sync_at = now
            failures_in_a_row[connector.id] = 0
            synced += 1
            if notify:
                try:
                    from app.services.push_service import push_service

                    await push_service.notify_ip_blocked(
                        ip=entry.ip_address,
                        reason=f"Blocked on {connector.name} ({connector.connector_type})",
                        duration="firewall ban",
                    )
                except Exception as push_err:
                    logger.debug(f"Push notification skipped: {push_err}")
        else:
            entry.error_message = (response_msg or f"Failed to push to {connector.name} (no details)")[:500]
            failures_in_a_row[connector.id] += 1
            failed += 1
            logger.warning("Firewall push failed: %s → %s: %s", entry.ip_address, connector.name, response_msg)
        await db.commit()

    return {"synced": synced, "failed": failed}
