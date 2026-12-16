"""Proxy host id -> its upstream servers (id, host, port), cached in memory.

The per-request traffic log (POST /api/internal/traffic/log) records which
upstream server answered. It used to select the host's full UpstreamServer rows
on every proxied request; this keeps the few columns it needs in memory instead,
like app.services.host_lookup does for domains.

The map is rebuilt every TTL_SECONDS, at once after any proxy host / upstream
change made through the API (invalidate(), called from the proxy-host apply
path), and when a host it has no entry for turns up, but no more often than
MISS_RELOAD_SECONDS (most hosts have no upstream servers at all, so a miss is
usually a real "none").
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.proxy_host import UpstreamServer

TTL_SECONDS = 30
MISS_RELOAD_SECONDS = 5


@dataclass(frozen=True, slots=True)
class UpstreamRef:
    """What match_upstream_server needs of an UpstreamServer row."""

    id: str
    host: str
    port: int


_map: dict[str, tuple[UpstreamRef, ...]] = {}
_loaded_at = float("-inf")
_lock = asyncio.Lock()


async def _reload(db: AsyncSession) -> None:
    global _map, _loaded_at
    rows = (
        await db.execute(
            select(UpstreamServer.proxy_host_id, UpstreamServer.id, UpstreamServer.host, UpstreamServer.port)
        )
    ).all()
    fresh: dict[str, list[UpstreamRef]] = {}
    for host_id, server_id, host, port in rows:
        fresh.setdefault(host_id, []).append(UpstreamRef(id=server_id, host=host, port=port))
    _map = {k: tuple(v) for k, v in fresh.items()}
    _loaded_at = time.monotonic()


async def servers_for(db: AsyncSession, proxy_host_id: str | None) -> tuple[UpstreamRef, ...]:
    """The upstream servers configured for ``proxy_host_id`` (empty when none)."""
    if not proxy_host_id:
        return ()
    age = time.monotonic() - _loaded_at
    if age > TTL_SECONDS or (proxy_host_id not in _map and age > MISS_RELOAD_SECONDS):
        async with _lock:
            # Another request may have reloaded while this one waited.
            age = time.monotonic() - _loaded_at
            if age > TTL_SECONDS or (proxy_host_id not in _map and age > MISS_RELOAD_SECONDS):
                await _reload(db)
    return _map.get(proxy_host_id, ())


def invalidate() -> None:
    """Forget the map (after an upstream/host write, or between tests). A fresh lock
    too, so one bound to a finished event loop is never waited on."""
    global _map, _loaded_at, _lock
    _map = {}
    _loaded_at = float("-inf")
    _lock = asyncio.Lock()
