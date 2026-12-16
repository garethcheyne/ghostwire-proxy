"""Domain -> proxy host id, cached in memory for the per-request traffic log.

The proxy posts one traffic-log entry per proxied request (about 135,000 a day on the
live install), and each used to load every proxy host to find which one a domain
belongs to. This keeps that map in memory: rebuilt every TTL seconds, and at once when
a domain it doesn't know turns up (so a host added a moment ago is logged straight
away), but no more often than MISS_RELOAD_SECONDS, so junk Host headers from scanners
can't turn every request back into a full read.
"""

from __future__ import annotations

import asyncio
import time

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.proxy_host import ProxyHost

TTL_SECONDS = 30
MISS_RELOAD_SECONDS = 5

_map: dict[str, str] = {}
_loaded_at = float("-inf")
_lock = asyncio.Lock()


async def _reload(db: AsyncSession) -> None:
    global _map, _loaded_at
    rows = (await db.execute(select(ProxyHost.id, ProxyHost.domain_names))).all()
    fresh: dict[str, str] = {}
    for host_id, domains in rows:
        for domain in domains or []:
            # First host listed wins, as the old loop's `break` did.
            fresh.setdefault(str(domain).lower(), host_id)
    _map = fresh
    _loaded_at = time.monotonic()


async def host_id_for(db: AsyncSession, domain: str | None) -> str | None:
    """The id of the proxy host serving `domain`, or None if no host has it."""
    if not domain:
        return None
    key = domain.lower()
    age = time.monotonic() - _loaded_at
    if age > TTL_SECONDS or (key not in _map and age > MISS_RELOAD_SECONDS):
        async with _lock:
            # Another request may have reloaded while this one waited.
            age = time.monotonic() - _loaded_at
            if age > TTL_SECONDS or (key not in _map and age > MISS_RELOAD_SECONDS):
                await _reload(db)
    return _map.get(key)


def invalidate() -> None:
    """Forget the map (tests, or after a host is renamed/removed). A fresh lock too, so
    one bound to a finished event loop (each test has its own) is never waited on."""
    global _map, _loaded_at, _lock
    _map = {}
    _loaded_at = float("-inf")
    _lock = asyncio.Lock()
