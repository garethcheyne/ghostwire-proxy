"""
System monitoring service for collecting metrics from the host system,
Docker containers, and database.
"""

import asyncio
import logging
import os
import time
import uuid
from datetime import UTC, datetime, timedelta

import psutil
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import AsyncSessionLocal
from app.models.system_metrics import SystemMetrics
from app.models.traffic_log import TrafficLog
from app.services import traffic_query as tq

logger = logging.getLogger(__name__)

# Try to import Docker SDK (optional dependency)
try:
    import docker

    DOCKER_AVAILABLE = True
except ImportError:
    DOCKER_AVAILABLE = False
    logger.info("Docker SDK not available - container metrics will be limited")

# /api/system/status is polled by every open System page; one snapshot serves
# them all for this long.
STATUS_CACHE_TTL = 15.0

# Tables whose (estimated) row counts the System page shows.
COUNTED_TABLES = ("traffic_logs", "proxy_hosts", "certificates", "users")

# /api/system/metrics returns at most about this many points per series.
METRICS_MAX_POINTS = 300


class SystemMonitorService:
    """Service for collecting and storing system metrics."""

    def __init__(self):
        self._docker_client = None
        self._last_network_counters = None
        self._last_network_time = None
        self._status_cache: tuple[float, dict] | None = None
        # (event loop, lock): one refresh at a time; rebuilt if the loop changes (tests).
        self._status_lock: tuple[asyncio.AbstractEventLoop, asyncio.Lock] | None = None
        # cpu_percent(interval=None) reports usage since the previous call; this
        # first call only primes it, so later calls never block the event loop.
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            logger.debug("Could not prime cpu_percent", exc_info=True)

    @property
    def docker_client(self):
        """Lazy-load Docker client."""
        if not DOCKER_AVAILABLE:
            return None
        if self._docker_client is None:
            try:
                self._docker_client = docker.from_env()
            except Exception as e:
                logger.warning(f"Could not connect to Docker: {e}")
                return None
        return self._docker_client

    async def get_system_status(self, *, use_cache: bool = True) -> dict:
        """Get current system status including all services.

        Served from a snapshot up to STATUS_CACHE_TTL seconds old, so several
        pages polling at once cost one set of checks.
        """
        if use_cache:
            cached = self._status_cache
            if cached and time.monotonic() - cached[0] < STATUS_CACHE_TTL:
                return cached[1]
            loop = asyncio.get_running_loop()
            if self._status_lock is None or self._status_lock[0] is not loop:
                self._status_lock = (loop, asyncio.Lock())
            async with self._status_lock[1]:
                cached = self._status_cache
                if cached and time.monotonic() - cached[0] < STATUS_CACHE_TTL:
                    return cached[1]
                status = await self._build_system_status()
                self._status_cache = (time.monotonic(), status)
                return status
        return await self._build_system_status()

    async def _build_system_status(self) -> dict:
        now = datetime.now(UTC)

        # Independent checks: run them side by side.
        services, containers, db_stats = await asyncio.gather(
            self._get_services_health(),
            self._get_container_info(),
            self._get_database_stats(),
        )

        # Non-blocking (cpu_percent was primed in __init__).
        resources = self._get_resource_metrics()

        return {
            "timestamp": now.isoformat(),
            "services": services,
            "resources": resources,
            "containers": containers,
            "database": db_stats,
        }

    async def _get_services_health(self) -> dict:
        """Check health of all services."""
        services = {}

        # API is healthy if we're running
        services["api"] = {
            "status": "healthy",
            "uptime": self._get_process_uptime(),
        }

        # Check PostgreSQL
        try:
            async with AsyncSessionLocal() as session:
                await session.execute(text("SELECT 1"))
            services["postgres"] = {"status": "healthy"}
        except Exception as e:
            services["postgres"] = {"status": "unhealthy", "error": str(e)}

        # Check Redis
        try:
            from app.core.redis import get_redis

            client = await get_redis()
            await client.ping()
            services["redis"] = {"status": "healthy"}
        except Exception as e:
            services["redis"] = {"status": "unhealthy", "error": str(e)}

        # Check Nginx via Docker or process
        nginx_status = await self._check_nginx_health()
        services["nginx"] = nginx_status

        return services

    async def _check_nginx_health(self) -> dict:
        """Check Nginx health status via HTTP health endpoint."""
        # Primary: HTTP health check against the nginx container
        try:
            import httpx

            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get("http://ghostwire-proxy-nginx:80/health")
                if resp.status_code == 200:
                    return {"status": "healthy", "container_status": "running"}
        except Exception as e:
            logger.debug(f"Nginx HTTP health check failed: {e}")

        # Fallback: Docker API
        if self.docker_client:
            try:
                containers = self.docker_client.containers.list(filters={"name": "ghostwire-proxy-nginx"})
                if containers:
                    container = containers[0]
                    if container.status == "running":
                        return {"status": "healthy", "container_status": container.status}
                    return {"status": "unhealthy", "container_status": container.status}
                return {"status": "unknown", "error": "Container not found"}
            except Exception as e:
                logger.debug(f"Docker check failed: {e}")

        # Fallback: check if nginx process is running
        for proc in psutil.process_iter(['name']):
            try:
                if 'nginx' in proc.info['name'].lower():
                    return {"status": "healthy", "process": True}
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return {"status": "unknown"}

    def _get_process_uptime(self) -> int:
        """Get current process uptime in seconds."""
        try:
            process = psutil.Process(os.getpid())
            return int(datetime.now().timestamp() - process.create_time())
        except Exception:
            return 0

    def _get_resource_metrics(self) -> dict:
        """Get current system resource metrics."""
        # CPU
        cpu_percent = psutil.cpu_percent(interval=None)
        cpu_count = psutil.cpu_count()

        # Memory
        memory = psutil.virtual_memory()

        # Disk (use /data if available, else /)
        disk_path = "/data" if os.path.exists("/data") else "/"
        try:
            disk = psutil.disk_usage(disk_path)
        except Exception:
            disk = psutil.disk_usage("/")

        # Network
        network = self._get_network_rates()

        return {
            "cpu": {
                "usage": round(cpu_percent, 1),
                "cores": cpu_count,
            },
            "memory": {
                "used": memory.used,
                "total": memory.total,
                "percent": round(memory.percent, 1),
                "available": memory.available,
            },
            "disk": {
                "used": disk.used,
                "total": disk.total,
                "percent": round(disk.percent, 1),
                "free": disk.free,
            },
            "network": network,
        }

    def _get_network_rates(self) -> dict:
        """Calculate network I/O rates."""
        try:
            counters = psutil.net_io_counters()
            now = datetime.now()

            if self._last_network_counters and self._last_network_time:
                time_diff = (now - self._last_network_time).total_seconds()
                if time_diff > 0:
                    bytes_sent_rate = (counters.bytes_sent - self._last_network_counters.bytes_sent) / time_diff
                    bytes_recv_rate = (counters.bytes_recv - self._last_network_counters.bytes_recv) / time_diff
                else:
                    bytes_sent_rate = 0
                    bytes_recv_rate = 0
            else:
                bytes_sent_rate = 0
                bytes_recv_rate = 0

            self._last_network_counters = counters
            self._last_network_time = now

            return {
                "bytes_sent_total": counters.bytes_sent,
                "bytes_recv_total": counters.bytes_recv,
                "bytes_sent_rate": round(bytes_sent_rate),
                "bytes_recv_rate": round(bytes_recv_rate),
            }
        except Exception as e:
            logger.debug(f"Could not get network stats: {e}")
            return {}

    async def _get_container_info(self) -> list:
        """Get Docker container information."""
        if not self.docker_client:
            return []

        loop = asyncio.get_running_loop()
        try:
            docker_containers = await loop.run_in_executor(
                None,
                lambda: self.docker_client.containers.list(all=True, filters={"name": "ghostwire-proxy"}),
            )

            # Fetch stats for all containers in parallel — each stats() call blocks ~1s
            tasks = [loop.run_in_executor(None, self._get_single_container_info, c) for c in docker_containers]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            return [r for r in results if not isinstance(r, Exception)]

        except Exception as e:
            logger.warning(f"Error listing containers: {e}")
            return []

    def _get_single_container_info(self, container) -> dict:
        """Fetch stats for one container (runs in thread pool)."""
        try:
            stats = container.stats(stream=False)

            cpu_percent = self._calculate_container_cpu(stats)

            memory_stats = stats.get("memory_stats", {})
            memory_used = memory_stats.get("usage", 0)
            memory_limit = memory_stats.get("limit", 0)
            memory_percent = (memory_used / memory_limit * 100) if memory_limit > 0 else 0

            networks = stats.get("networks", {})
            network_rx = sum(n.get("rx_bytes", 0) for n in networks.values())
            network_tx = sum(n.get("tx_bytes", 0) for n in networks.values())

            started_at = None
            if container.attrs.get("State", {}).get("StartedAt"):
                try:
                    started_str = container.attrs["State"]["StartedAt"]
                    if started_str and started_str != "0001-01-01T00:00:00Z":
                        if "." in started_str:
                            started_str = started_str.split(".")[0] + "Z"
                        started_at = datetime.fromisoformat(started_str.replace("Z", "+00:00"))
                except Exception:  # noqa: S110  an unparseable start time just shows as unknown
                    pass

            return {
                "name": container.name,
                "id": container.short_id,
                "status": container.status,
                "cpu_percent": round(cpu_percent, 1),
                "memory_used": memory_used,
                "memory_limit": memory_limit,
                "memory_percent": round(memory_percent, 1),
                "network_rx_bytes": network_rx,
                "network_tx_bytes": network_tx,
                "started_at": started_at.isoformat() if started_at else None,
                "uptime": self._calculate_uptime(started_at) if started_at else None,
            }
        except Exception as e:
            logger.debug(f"Error getting stats for container {container.name}: {e}")
            return {
                "name": container.name,
                "id": container.short_id,
                "status": container.status,
                "error": str(e),
            }

    def _calculate_container_cpu(self, stats: dict) -> float:
        """Calculate container CPU percentage from Docker stats."""
        try:
            cpu_stats = stats.get("cpu_stats", {})
            precpu_stats = stats.get("precpu_stats", {})

            cpu_usage = cpu_stats.get("cpu_usage", {})
            precpu_usage = precpu_stats.get("cpu_usage", {})

            cpu_delta = cpu_usage.get("total_usage", 0) - precpu_usage.get("total_usage", 0)
            system_delta = cpu_stats.get("system_cpu_usage", 0) - precpu_stats.get("system_cpu_usage", 0)

            if system_delta > 0 and cpu_delta > 0:
                cpu_count = len(cpu_usage.get("percpu_usage", [])) or 1
                return (cpu_delta / system_delta) * cpu_count * 100

            return 0.0
        except Exception:
            return 0.0

    def _calculate_uptime(self, started_at: datetime) -> str:
        """Calculate human-readable uptime string."""
        if not started_at:
            return None

        now = datetime.now(UTC)
        delta = now - started_at

        days = delta.days
        hours, remainder = divmod(delta.seconds, 3600)
        minutes, _ = divmod(remainder, 60)

        if days > 0:
            return f"{days}d {hours}h"
        elif hours > 0:
            return f"{hours}h {minutes}m"
        else:
            return f"{minutes}m"

    async def _get_database_stats(self) -> dict:
        """Get PostgreSQL database statistics."""
        try:
            async with AsyncSessionLocal() as session:
                # Get database size
                size_result = await session.execute(text("SELECT pg_database_size(current_database())"))
                db_size = size_result.scalar() or 0

                # Get connection count
                conn_result = await session.execute(
                    text("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()")
                )
                connections = conn_result.scalar() or 0

                # Row counts are estimates from the statistics, not count(*):
                # counting traffic_logs means reading the whole table on every poll.
                table_counts = await self._estimated_row_counts(session)

                return {
                    "size_bytes": db_size,
                    "connections": connections,
                    "table_counts": table_counts,
                }
        except Exception as e:
            logger.warning(f"Could not get database stats: {e}")
            return {"error": str(e)}

    async def _estimated_row_counts(self, session: AsyncSession) -> dict:
        """Live-row estimates: the statistics collector's n_live_tup (kept current on
        every insert/delete), else the planner's reltuples (-1 = never analysed)."""
        rows = (
            await session.execute(
                text(
                    "SELECT c.relname, s.n_live_tup, c.reltuples FROM pg_class c "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid "
                    "WHERE n.nspname = current_schema() AND c.relkind IN ('r', 'p') "
                    "AND c.relname = ANY(CAST(:names AS text[]))"
                ),
                {"names": list(COUNTED_TABLES)},
            )
        ).all()
        found = {}
        for name, live, reltuples in rows:
            if live is not None and live > 0:
                found[name] = int(live)
            elif reltuples is not None and reltuples >= 0:
                found[name] = int(reltuples)
            else:
                found[name] = int(live or 0)
        return {t: found[t] for t in COUNTED_TABLES if t in found}

    async def get_metrics_history(self, period: str = "24h", db: AsyncSession = None) -> list:
        """Get historical system metrics."""
        period_map = {
            "1h": timedelta(hours=1),
            "6h": timedelta(hours=6),
            "24h": timedelta(hours=24),
            "7d": timedelta(days=7),
            "30d": timedelta(days=30),
        }

        delta = period_map.get(period, timedelta(hours=24))
        start_time = datetime.now(UTC) - delta

        # Short periods hold few rows (one a minute); longer ones are averaged
        # into at most ~METRICS_MAX_POINTS buckets.
        stride = None
        if delta > timedelta(hours=6):
            stride = timedelta(seconds=max(60, int(delta.total_seconds() // METRICS_MAX_POINTS)))

        if db is None:
            async with AsyncSessionLocal() as session:
                return await self._fetch_metrics_history(session, start_time, stride)
        return await self._fetch_metrics_history(db, start_time, stride)

    async def _fetch_metrics_history(
        self, db: AsyncSession, start_time: datetime, stride: timedelta | None = None
    ) -> list:
        """Fetch metrics from database, averaged into ``stride`` buckets when given."""
        if stride is not None:
            rows = (
                await db.execute(
                    text(
                        "SELECT date_bin(CAST(:stride AS interval), timestamp, CAST(:origin AS timestamptz)) AS ts, "
                        "avg(cpu_usage) AS cpu_usage, avg(memory_percent) AS memory_percent, "
                        "round(avg(memory_used))::bigint AS memory_used, avg(disk_percent) AS disk_percent, "
                        "round(avg(disk_used))::bigint AS disk_used, "
                        # Cumulative counters: the bucket's last (largest) value.
                        "max(network_bytes_sent) AS network_bytes_sent, max(network_bytes_recv) AS network_bytes_recv, "
                        # Per-sample figures: the bucket's average sample.
                        "round(avg(request_count))::bigint AS request_count, "
                        "round(avg(active_connections))::bigint AS active_connections "
                        "FROM system_metrics WHERE timestamp >= :start GROUP BY 1 ORDER BY 1"
                    ),
                    {"stride": stride, "origin": tq.ORIGIN, "start": start_time},
                )
            ).mappings()
            return [
                {
                    "timestamp": r["ts"].isoformat(),
                    "cpu_usage": round(r["cpu_usage"], 2) if r["cpu_usage"] is not None else None,
                    "memory_percent": round(r["memory_percent"], 2) if r["memory_percent"] is not None else None,
                    "memory_used": r["memory_used"],
                    "disk_percent": round(r["disk_percent"], 2) if r["disk_percent"] is not None else None,
                    "disk_used": r["disk_used"],
                    "network_bytes_sent": r["network_bytes_sent"],
                    "network_bytes_recv": r["network_bytes_recv"],
                    "request_count": r["request_count"],
                    "active_connections": r["active_connections"],
                }
                for r in rows
            ]

        query = select(SystemMetrics).where(SystemMetrics.timestamp >= start_time).order_by(SystemMetrics.timestamp)
        result = await db.execute(query)
        metrics = result.scalars().all()

        return [
            {
                "timestamp": m.timestamp.isoformat(),
                "cpu_usage": m.cpu_usage,
                "memory_percent": m.memory_percent,
                "memory_used": m.memory_used,
                "disk_percent": m.disk_percent,
                "disk_used": m.disk_used,
                "network_bytes_sent": m.network_bytes_sent,
                "network_bytes_recv": m.network_bytes_recv,
                "request_count": m.request_count,
                "active_connections": m.active_connections,
            }
            for m in metrics
        ]

    async def get_traffic_throughput(self, period: str = "24h", db: AsyncSession = None) -> list:
        """Get traffic throughput metrics from traffic logs."""
        period_map = {
            "1h": (timedelta(hours=1), timedelta(minutes=5)),
            "6h": (timedelta(hours=6), timedelta(minutes=15)),
            "24h": (timedelta(hours=24), timedelta(hours=1)),
            "7d": (timedelta(days=7), timedelta(hours=6)),
            "30d": (timedelta(days=30), timedelta(days=1)),
        }

        total_delta, interval = period_map.get(period, (timedelta(hours=24), timedelta(hours=1)))
        start_time = datetime.now(UTC) - total_delta

        if db is None:
            async with AsyncSessionLocal() as session:
                return await self._fetch_traffic_throughput(session, start_time, interval)
        return await self._fetch_traffic_throughput(db, start_time, interval)

    async def _fetch_traffic_throughput(
        self,
        db: AsyncSession,
        start_time: datetime,
        interval: timedelta,
    ) -> list:
        """Throughput buckets via traffic_query.aggregate: whole-hour strides read the
        hourly rollup (plus the not-yet-rolled tail), sub-hour strides (1h / 6h
        periods only) read raw rows. Raw reads run under a statement timeout."""
        # The load the proxy carried: LAN gateway (internal) traffic counts here.
        f = tq.TrafficFilters(start=start_time, include_internal=True)
        rows = await tq.aggregate(db, f, (), stride=interval, order="bucket")

        # Timestamps stay naive UTC ("2026-12-17T10:00:00"), as this endpoint always returned.
        return [
            {
                "timestamp": r["bucket"].astimezone(UTC).replace(tzinfo=None).isoformat(),
                "requests": r["requests"],
                "bytes_sent": r["bytes_sent"],
                "bytes_received": r["bytes_received"],
            }
            for r in rows
        ]

    async def collect_and_store_metrics(self):
        """Collect current metrics and store in database."""
        try:
            resources = self._get_resource_metrics()
            network = self._get_network_rates()

            # Get request count for the last minute
            async with AsyncSessionLocal() as session:
                one_min_ago = datetime.now(UTC) - timedelta(minutes=1)
                req_count = await session.execute(
                    select(func.count(TrafficLog.id)).where(TrafficLog.timestamp >= one_min_ago)
                )
                request_count = req_count.scalar() or 0

                # Get database stats
                db_stats = await self._get_database_stats()

                # Create metrics record
                metrics = SystemMetrics(
                    id=str(uuid.uuid4()),
                    timestamp=datetime.now(UTC),
                    cpu_usage=resources["cpu"]["usage"],
                    cpu_count=resources["cpu"]["cores"],
                    memory_used=resources["memory"]["used"],
                    memory_total=resources["memory"]["total"],
                    memory_percent=resources["memory"]["percent"],
                    disk_used=resources["disk"]["used"],
                    disk_total=resources["disk"]["total"],
                    disk_percent=resources["disk"]["percent"],
                    network_bytes_sent=network.get("bytes_sent_total"),
                    network_bytes_recv=network.get("bytes_recv_total"),
                    request_count=request_count,
                    db_connections=db_stats.get("connections"),
                    db_size_bytes=db_stats.get("size_bytes"),
                )

                session.add(metrics)
                await session.commit()

                logger.debug("Stored system metrics")

        except Exception as e:
            logger.error(f"Error collecting system metrics: {e}")

    async def cleanup_old_metrics(self, retention_days: int = 90):
        """Delete metrics older than retention period."""
        try:
            async with AsyncSessionLocal() as session:
                cutoff = datetime.now(UTC) - timedelta(days=retention_days)

                # Delete old system metrics
                await session.execute(text("DELETE FROM system_metrics WHERE timestamp < :cutoff"), {"cutoff": cutoff})

                # Delete old container metrics
                await session.execute(
                    text("DELETE FROM container_metrics WHERE timestamp < :cutoff"), {"cutoff": cutoff}
                )

                await session.commit()
                logger.info(f"Cleaned up metrics older than {retention_days} days")

        except Exception as e:
            logger.error(f"Error cleaning up old metrics: {e}")


# Global service instance
system_monitor_service = SystemMonitorService()
