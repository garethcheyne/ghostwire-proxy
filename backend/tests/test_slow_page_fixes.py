"""Enhancement 14 (slow admin pages): rollup-backed reports, cheaper stats, write-path caches.

Covers the upstream-server cache on the traffic-log write path, the slim honeypot hit
list and its detail endpoint, the merged stats endpoints, the host report's shape and
its timeout degradation, auth errors from the rollup, the System page's cheaper
queries, update checks served from the stored result, and migration 0025.
"""

import asyncio
import importlib.util
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from app.models.agent_detection import AgentHoneytoken
from app.models.honeypot import HoneypotHit, HoneypotTrap
from app.models.proxy_host import ProxyHost, UpstreamServer
from app.models.system_metrics import SystemMetrics
from app.models.traffic_log import TrafficLog
from app.models.waf import ThreatEvent
from app.services import host_report_service as hr
from app.services import traffic_rollup_service as rollup
from app.services import upstream_lookup
from sqlalchemy import select, text

from tests.conftest import TestSessionLocal
from tests.test_traffic_query import NOW, make_traffic

INTERNAL = {"X-Internal-Auth": "test-internal-token"}


@pytest.fixture
async def traffic(db_session):
    return await make_traffic(db_session)


@pytest.fixture(autouse=True)
def _test_sessions(monkeypatch):
    """Code that opens its own sessions gets the test engine's (disposed after each
    test), not the app engine's, whose pooled connections belong to an earlier
    test's closed event loop."""
    monkeypatch.setattr(hr, "AsyncSessionLocal", TestSessionLocal)
    monkeypatch.setattr("app.services.system_service.AsyncSessionLocal", TestSessionLocal)
    monkeypatch.setattr("app.core.database.AsyncSessionLocal", TestSessionLocal)


def _host(domain: str) -> ProxyHost:
    return ProxyHost(
        id=str(uuid.uuid4()),
        domain_names=[domain],
        forward_scheme="http",
        forward_host="10.0.0.5",
        forward_port=8080,
    )


@pytest.fixture
def nginx_ok():
    """Config generation and reload pass without touching nginx or the disk."""
    with (
        patch("app.api.routes.proxy_hosts.generate_all_configs", new=AsyncMock(return_value=[])),
        patch("app.api.routes.proxy_hosts.backup_configs"),
        patch("app.api.routes.proxy_hosts.test_nginx_config", return_value=(True, "ok")),
        patch("app.api.routes.proxy_hosts.reload_nginx", return_value=(True, "ok")),
        patch("app.api.routes.proxy_hosts.cache_delete_prefix", new=AsyncMock()),
    ):
        yield


# ─── Upstream server cache (traffic-log write path) ─────────────────────────


class TestUpstreamCache:
    async def _counting_reloads(self, monkeypatch) -> list:
        calls = []
        real = upstream_lookup._reload

        async def counting(db):
            calls.append(1)
            await real(db)

        monkeypatch.setattr(upstream_lookup, "_reload", counting)
        return calls

    async def test_hit_does_not_query_again(self, db_session, monkeypatch):
        h = _host("lb.example.test")
        db_session.add(h)
        await db_session.flush()
        s = UpstreamServer(proxy_host_id=h.id, host="10.0.0.5", port=8080)
        db_session.add(s)
        await db_session.commit()
        calls = await self._counting_reloads(monkeypatch)

        first = await upstream_lookup.servers_for(db_session, h.id)
        second = await upstream_lookup.servers_for(db_session, h.id)
        assert [(r.id, r.host, r.port) for r in first] == [(s.id, "10.0.0.5", 8080)]
        assert second == first
        assert len(calls) == 1

    async def test_miss_reloads(self, db_session, monkeypatch):
        a, b = _host("a.lb.test"), _host("b.lb.test")
        db_session.add_all([a, b])
        await db_session.flush()
        db_session.add(UpstreamServer(proxy_host_id=a.id, host="10.0.0.5", port=80))
        await db_session.commit()
        assert len(await upstream_lookup.servers_for(db_session, a.id)) == 1

        # b gets a server after the map was built; a lookup for it reloads.
        db_session.add(UpstreamServer(proxy_host_id=b.id, host="10.0.0.6", port=81))
        await db_session.commit()
        monkeypatch.setattr(upstream_lookup, "MISS_RELOAD_SECONDS", -1)
        calls = await self._counting_reloads(monkeypatch)
        got = await upstream_lookup.servers_for(db_session, b.id)
        assert [(r.host, r.port) for r in got] == [("10.0.0.6", 81)]
        assert len(calls) == 1

    async def test_upstream_write_invalidates(self, client, auth_headers, db_session, nginx_ok, monkeypatch):
        h = _host("w.lb.test")
        db_session.add(h)
        await db_session.flush()
        db_session.add(UpstreamServer(proxy_host_id=h.id, host="10.0.0.5", port=8080))
        await db_session.commit()
        assert len(await upstream_lookup.servers_for(db_session, h.id)) == 1

        # Only an invalidation can refresh it now.
        monkeypatch.setattr(upstream_lookup, "TTL_SECONDS", 10**9)
        monkeypatch.setattr(upstream_lookup, "MISS_RELOAD_SECONDS", 10**9)
        r = await client.post(
            f"/api/proxy-hosts/{h.id}/upstreams", headers=auth_headers, json={"host": "10.0.0.7", "port": 8081}
        )
        assert r.status_code == 201, r.text
        got = await upstream_lookup.servers_for(db_session, h.id)
        assert sorted((x.host, x.port) for x in got) == [("10.0.0.5", 8080), ("10.0.0.7", 8081)]

    async def test_traffic_log_records_upstream_server(self, client, db_session):
        h = _host("log.lb.test")
        db_session.add(h)
        await db_session.flush()
        s1 = UpstreamServer(proxy_host_id=h.id, host="10.0.0.5", port=8080)
        s2 = UpstreamServer(proxy_host_id=h.id, host="10.0.0.5", port=8081)
        db_session.add_all([s1, s2])
        await db_session.commit()
        body = {
            "timestamp": int(datetime.now(UTC).timestamp()),
            "client_ip": "198.51.100.1",
            "method": "GET",
            "uri": "/",
            "host": "log.lb.test",
            "status_code": 200,
            "response_time_ms": 12,
            "upstream_addr": "10.0.0.5:8080, 10.0.0.5:8081",
            "upstream_status": "502, 200",
        }
        r = await client.post("/api/internal/traffic/log", headers=INTERNAL, json=body)
        assert r.json() == {"status": "logged"}
        row = (await db_session.execute(select(TrafficLog).where(TrafficLog.proxy_host_id == h.id))).scalar_one()
        assert row.upstream_server_id == s2.id


# ─── Honeypot: slim list, detail, stats, background enrichment ──────────────


@pytest.fixture
async def honeypot(db_session):
    t1 = HoneypotTrap(path="/wp-login.php", name="wp", enabled=True, hit_count=2)
    t2 = HoneypotTrap(path="/.env", name="env", enabled=False, hit_count=1)
    db_session.add_all([t1, t2])
    await db_session.flush()
    now = datetime.now(UTC)
    hits = [
        HoneypotHit(
            trap_id=t1.id,
            trap_path=t1.path,
            client_ip="192.0.2.1",
            request_headers='{"x": "1"}',
            request_body="user=a",
            action_taken="blocked",
            timestamp=now,
        ),
        HoneypotHit(trap_id=t1.id, trap_path=t1.path, client_ip="192.0.2.1", timestamp=now - timedelta(minutes=1)),
        HoneypotHit(trap_id=t2.id, trap_path=t2.path, client_ip="192.0.2.2", timestamp=now - timedelta(days=10)),
    ]
    db_session.add_all(hits)
    await db_session.commit()
    return {"traps": [t1, t2], "hits": hits, "now": now}


class TestHoneypot:
    async def test_list_without_payload(self, client, auth_headers, honeypot):
        r = await client.get("/api/honeypot/hits", headers=auth_headers, params={"include_payload": "false"})
        assert r.status_code == 200
        rows = r.json()
        assert len(rows) == 3
        assert all(x["request_headers"] is None and x["request_body"] is None for x in rows)
        assert rows[0]["id"] == honeypot["hits"][0].id
        assert rows[0]["client_ip"] == "192.0.2.1" and rows[0]["action_taken"] == "blocked"

    async def test_list_with_payload_by_default(self, client, auth_headers, honeypot):
        rows = (await client.get("/api/honeypot/hits", headers=auth_headers)).json()
        assert rows[0]["request_headers"] == '{"x": "1"}' and rows[0]["request_body"] == "user=a"

    async def test_detail(self, client, auth_headers, honeypot):
        hit = honeypot["hits"][0]
        r = await client.get(f"/api/honeypot/hits/{hit.id}", headers=auth_headers)
        assert r.status_code == 200
        assert r.json()["request_body"] == "user=a" and r.json()["trap_path"] == "/wp-login.php"
        assert (await client.get("/api/honeypot/hits/nope", headers=auth_headers)).status_code == 404
        assert (await client.get(f"/api/honeypot/hits/{hit.id}")).status_code == 401

    async def test_stats_numbers(self, client, auth_headers, honeypot):
        body = (await client.get("/api/honeypot/stats", headers=auth_headers)).json()
        now = datetime.now(UTC)
        today = now.replace(hour=0, minute=0, second=0, microsecond=0)
        week = today - timedelta(days=today.weekday())
        stamps = [h.timestamp for h in honeypot["hits"]]
        assert body["total_traps"] == 2 and body["active_traps"] == 1
        assert body["total_hits"] == 3
        assert body["hits_today"] == sum(t >= today for t in stamps)
        assert body["hits_this_week"] == sum(t >= week for t in stamps)
        assert body["unique_ips"] == 2
        assert body["auto_blocked"] == 1
        assert body["top_attackers"][0] == {"ip": "192.0.2.1", "hits": 2, "country": None}
        assert [t["path"] for t in body["top_traps"]] == ["/wp-login.php", "/.env"]
        assert len(body["recent_hits"]) == 3

    async def test_hit_enriches_in_background(self, client, db_session, honeypot):
        from app.api.routes import internal

        enrich = AsyncMock()
        with patch("app.services.enrichment_service.enrich_ip", new=enrich):
            r = await client.post(
                "/api/internal/honeypot/hit",
                headers=INTERNAL,
                json={"trap_id": honeypot["traps"][0].id, "trap_path": "/wp-login.php", "client_ip": "192.0.2.9"},
            )
            assert r.json() == {"status": "blocked", "ip": "192.0.2.9"}
            await asyncio.gather(*list(internal._background_tasks))
        assert enrich.await_count == 1
        assert enrich.await_args.args[1] == "192.0.2.9"
        saved = (await db_session.execute(select(HoneypotHit).where(HoneypotHit.client_ip == "192.0.2.9"))).scalar_one()
        assert saved.action_taken == "blocked"

    async def test_background_enrichment_never_raises(self):
        from app.api.routes import internal

        with patch("app.services.enrichment_service.enrich_ip", new=AsyncMock(side_effect=RuntimeError("down"))):
            await internal._enrich_in_background("192.0.2.10")
        assert "192.0.2.10" not in internal._enriching_ips


# ─── Agent detection stats / WAF by host ────────────────────────────────────


async def test_agent_stats_merged_counts(client, db_session, auth_headers):
    from app.services import agent_detection_service as svc

    await svc.record_detection(db_session, client_ip="192.0.2.30", verdict="confirmed", score=100, reasons=["x"])
    await svc.record_detection(db_session, client_ip="192.0.2.31", verdict="suspected", score=40, reasons=["y"])
    db_session.add_all([AgentHoneytoken(token="tok-a", used=True), AgentHoneytoken(token="tok-b")])
    await db_session.commit()
    body = (await client.get("/api/agent-detection/stats", headers=auth_headers)).json()
    assert body["total_detections"] == 2 and body["confirmed"] == 1 and body["suspected"] == 1
    assert body["detections_today"] == 2 and body["engaged"] == 0
    assert body["honeytokens_served"] == 2 and body["honeytokens_used"] == 1
    assert [a["ip"] for a in body["top_agents"]] == ["192.0.2.30", "192.0.2.31"]
    assert body["enabled"] is False


async def test_waf_threats_by_host_one_query(client, db_session, auth_headers):
    def ev(host, cat):
        return ThreatEvent(client_ip="203.0.113.1", host=host, category=cat, severity="high")

    db_session.add_all(
        [ev("a.test", "sqli") for _ in range(3)]
        + [ev("a.test", "xss"), ev("b.test", "xss"), ev("b.test", "xss"), ev(None, "xss")]
    )
    await db_session.commit()
    body = (await client.get("/api/waf/threats/by-host", headers=auth_headers)).json()
    assert body == [
        {"host": "a.test", "total": 4, "categories": {"sqli": 3, "xss": 1}},
        {"host": "b.test", "total": 2, "categories": {"xss": 2}},
    ]


# ─── Host report ────────────────────────────────────────────────────────────

REPORT_KEYS = {
    "overview": {
        "total_requests",
        "unique_visitors",
        "bytes_sent",
        "bytes_received",
        "error_count",
        "error_rate",
        "bot_requests",
        "bot_percent",
        "human_requests",
        "identified_users",
        "avg_response_time_ms",
        "p50_response_time_ms",
        "p95_response_time_ms",
        "p99_response_time_ms",
        "max_response_time_ms",
        "requests_change_percent",
        "visitors_change_percent",
        "previous_requests",
        "previous_visitors",
    },
    "timeseries": {"bucket", "points"},
    "paths": {"top_paths", "slowest_paths", "error_paths"},
    "responses": {"status_families", "status_codes", "methods"},
    "clients": {
        "sample_size",
        "total_in_period",
        "sampled",
        "browsers",
        "operating_systems",
        "devices",
        "bots",
        "human_requests",
        "bot_requests",
        "human_percent",
        "bot_percent",
    },
    "geography": {"countries", "unlocated_requests"},
    "referrers": {"referrers", "referring_domains", "direct_requests"},
    "visitors": {"top_ips", "authenticated_users"},
}


class TestHostReport:
    async def test_same_keys_and_rollup_numbers(self, client, auth_headers, traffic):
        await rollup.refresh(NOW, session_factory=TestSessionLocal)
        r = await client.get(f"/api/reports/hosts/{traffic['a'].id}", headers=auth_headers, params={"period": "7d"})
        assert r.status_code == 200
        body = r.json()
        assert set(body) >= {*REPORT_KEYS, "security", "lifetime", "nodes", "host", "meta"}
        for section, keys in REPORT_KEYS.items():
            assert set(body[section]) == keys, section
        ov = body["overview"]
        # 60 spread over 3 days + the retried request + the websocket = 62, 12 of them 502s.
        assert ov["total_requests"] == 62 and ov["error_count"] == 12 and ov["unique_visitors"] == 1
        assert ov["max_response_time_ms"] == 79  # the websocket is left out
        assert sum(p["requests"] for p in body["timeseries"]["points"]) == 62
        assert body["timeseries"]["bucket"] == "day"
        assert body["responses"]["status_families"] == {"2xx": 49, "3xx": 0, "4xx": 0, "5xx": 12, "other": 1}
        assert body["responses"]["methods"] == [{"method": "GET", "requests": 62, "percent": 100.0}]
        assert body["clients"]["sample_size"] == 62 and body["clients"]["total_in_period"] == 62
        assert {p["uri"] for p in body["paths"]["slowest_paths"]} == {"/api/item/0", "/api/item/1", "/api/item/2"}
        assert body["referrers"]["direct_requests"] == 62

    async def test_raw_timeout_degrades_a_section(self, monkeypatch):
        monkeypatch.setattr(hr, "RAW_STATEMENT_TIMEOUT_MS", 50)

        async def run():
            async with hr._raw_session() as s:
                await s.execute(text("SELECT pg_sleep(2)"))
            return {"rows": [1]}

        out = await hr._degradable("test", run, lambda: {"rows": []})
        assert out == {"rows": [], "degraded": True, "degraded_reason": "timeout"}

    async def test_distinct_timeout_keeps_rollup_figures(self, client, auth_headers, traffic, monkeypatch):
        monkeypatch.setattr(hr, "RAW_STATEMENT_TIMEOUT_MS", 50)

        async def slow_distinct(*a, **kw):
            async with hr._raw_session() as s:
                await s.execute(text("SELECT pg_sleep(2)"))

        monkeypatch.setattr(hr, "_distinct_pass", slow_distinct)
        body = (
            await client.get(f"/api/reports/hosts/{traffic['a'].id}", headers=auth_headers, params={"period": "7d"})
        ).json()
        assert body["overview"]["degraded"] is True
        assert body["overview"]["unique_visitors"] is None
        assert body["overview"]["total_requests"] == 62
        assert body["timeseries"]["degraded"] is True
        assert all(p["unique_visitors"] is None for p in body["timeseries"]["points"])


# ─── Auth errors from the rollup ────────────────────────────────────────────


async def test_auth_errors_counts_from_rollup(client, auth_headers, db_session):
    h = _host("auth.example.test")
    db_session.add(h)
    await db_session.flush()
    logs = []
    for i in range(12):
        logs.append(
            TrafficLog(
                proxy_host_id=h.id,
                timestamp=NOW - timedelta(minutes=i * 150),  # spans rolled-up hours and the tail
                client_ip="198.51.100.50" if i % 3 else "198.51.100.51",
                request_method="GET",
                request_uri="/admin",
                status=401 if i % 2 else 403,
            )
        )
    logs.append(
        TrafficLog(
            proxy_host_id=h.id,
            timestamp=NOW,
            client_ip="198.51.100.52",
            request_method="GET",
            request_uri="/",
            status=200,
        )
    )
    db_session.add_all(logs)
    await db_session.commit()
    await rollup.refresh(NOW, session_factory=TestSessionLocal)

    body = (await client.get("/api/analytics/auth-errors", headers=auth_headers, params={"period": "7d"})).json()
    assert body["summary"]["total_401"] == 6 and body["summary"]["total_403"] == 6
    assert body["top_hosts"] == [{"host": "auth.example.test", "count": 12}]
    assert {o["ip"]: o["count"] for o in body["top_offenders"]} == {"198.51.100.50": 8, "198.51.100.51": 4}
    assert len(body["recent_events"]) == 12


# ─── System page ────────────────────────────────────────────────────────────


class TestSystem:
    async def test_estimated_row_counts(self, db_session):
        from app.services.system_service import COUNTED_TABLES, SystemMonitorService

        counts = await SystemMonitorService()._estimated_row_counts(db_session)
        assert set(counts) == set(COUNTED_TABLES)
        assert all(isinstance(v, int) and v >= 0 for v in counts.values())

    async def test_status_is_cached(self):
        from app.services.system_service import SystemMonitorService

        svc = SystemMonitorService()
        build = AsyncMock(return_value={"timestamp": "t"})
        with patch.object(svc, "_build_system_status", new=build):
            await svc.get_system_status()
            await svc.get_system_status()
            await svc.get_system_status(use_cache=False)
        assert build.await_count == 2

    async def test_metrics_downsampled(self, db_session):
        from app.services.system_service import METRICS_MAX_POINTS, SystemMonitorService

        now = datetime.now(UTC)
        db_session.add_all(
            [
                SystemMetrics(
                    timestamp=now - timedelta(minutes=i), cpu_usage=10.0, memory_percent=50.0, request_count=4
                )
                for i in range(1, 1400)
            ]
        )
        await db_session.commit()
        svc = SystemMonitorService()
        day = await svc.get_metrics_history("24h", db_session)
        assert 0 < len(day) <= METRICS_MAX_POINTS + 1
        assert set(day[0]) == {
            "timestamp",
            "cpu_usage",
            "memory_percent",
            "memory_used",
            "disk_percent",
            "disk_used",
            "network_bytes_sent",
            "network_bytes_recv",
            "request_count",
            "active_connections",
        }
        assert day[0]["cpu_usage"] == 10.0 and day[0]["request_count"] == 4
        hour = await svc.get_metrics_history("1h", db_session)
        assert len(hour) == 59  # short periods are not averaged

    async def test_throughput_from_rollup(self, db_session, traffic):
        from app.services.system_service import SystemMonitorService

        await rollup.refresh(NOW, session_factory=TestSessionLocal)
        svc = SystemMonitorService()
        points = await svc.get_traffic_throughput("7d", db_session)
        assert sum(p["requests"] for p in points) == len(traffic["logs"])
        assert "+" not in points[0]["timestamp"]  # still naive UTC, as before
        short = await svc.get_traffic_throughput("1h", db_session)
        cutoff = datetime.now(UTC) - timedelta(hours=1)
        assert sum(p["requests"] for p in short) == sum(lg.timestamp >= cutoff for lg in traffic["logs"])


# ─── Updates served from the stored check ───────────────────────────────────


class _FakeRedis:
    def __init__(self):
        self.data: dict[str, str] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, ex=None):
        self.data[key] = value


class TestUpdates:
    @pytest.fixture
    def fake_redis(self, monkeypatch):
        fake = _FakeRedis()
        monkeypatch.setattr("app.services.update_service.get_redis", AsyncMock(return_value=fake))
        return fake

    @pytest.fixture
    def http(self, monkeypatch):
        from app.services.update_service import update_service

        client = MagicMock()
        resp = MagicMock(status_code=200)
        resp.json.return_value = [{"tag_name": "v2099.01.01.0000", "name": "Future", "draft": False}]
        client.get = AsyncMock(return_value=resp)
        monkeypatch.setattr(update_service, "_http_client", client)
        return client

    async def test_app_check_uses_stored_result_unless_forced(self, client, auth_headers, fake_redis, http):
        from app.services.update_service import APP_CHECK_KEY

        stored = {
            "current_version": "old",
            "latest_version": "2000.01.01.0000",
            "update_available": True,
            "releases": [],
            "error": None,
        }
        fake_redis.data[APP_CHECK_KEY] = json.dumps({"checked_at": datetime.now(UTC).isoformat(), "result": stored})

        body = (await client.get("/api/updates/check/app", headers=auth_headers)).json()
        assert http.get.await_count == 0
        assert body["latest_version"] == "2000.01.01.0000"
        assert body["update_available"] is False  # recomputed against the running version

        body = (await client.get("/api/updates/check/app", headers=auth_headers, params={"force": "true"})).json()
        assert http.get.await_count == 1
        assert body["latest_version"] == "2099.01.01.0000" and body["update_available"] is True
        # The live answer is stored for the next caller.
        assert json.loads(fake_redis.data[APP_CHECK_KEY])["result"]["latest_version"] == "2099.01.01.0000"

    async def test_stale_result_is_refreshed(self, client, auth_headers, fake_redis, http):
        from app.services.update_service import APP_CHECK_KEY

        old = (datetime.now(UTC) - timedelta(days=30)).isoformat()
        fake_redis.data[APP_CHECK_KEY] = json.dumps({"checked_at": old, "result": {"latest_version": "1"}})
        body = (await client.get("/api/updates/check/app", headers=auth_headers)).json()
        assert http.get.await_count == 1 and body["latest_version"] == "2099.01.01.0000"

    async def test_base_images_from_stored_result(self, client, auth_headers, db_session, fake_redis, http):
        from app.models.update import BaseImageVersion
        from app.services.update_service import BASE_IMAGES, IMAGES_CHECK_KEY

        db_session.add(BaseImageVersion(container_name="redis", image_name="redis:7-alpine", current_digest="sha:old"))
        await db_session.commit()
        stored = {c: {"latest_digest": f"sha:{c}", "error": None} for c in BASE_IMAGES}
        stored["redis"]["latest_digest"] = "sha:new"
        fake_redis.data[IMAGES_CHECK_KEY] = json.dumps({"checked_at": datetime.now(UTC).isoformat(), "result": stored})

        rows = (await client.get("/api/updates/check/base-images", headers=auth_headers)).json()
        assert http.get.await_count == 0
        by = {r["container"]: r for r in rows}
        assert set(by) == set(BASE_IMAGES)
        assert by["redis"]["update_available"] is True and by["redis"]["current_digest"] == "sha:old"
        assert by["api"]["update_available"] is False


# ─── Migration 0025 ─────────────────────────────────────────────────────────


def test_migration_0025_importable():
    path = Path(__file__).resolve().parents[1] / "alembic" / "versions" / "0025_drop_unused_traffic_indexes.py"
    spec = importlib.util.spec_from_file_location("migration_0025", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0025" and mod.down_revision == "0024"
    assert callable(mod.upgrade) and callable(mod.downgrade)


def test_models_no_longer_define_dropped_indexes():
    names = {i.name for i in TrafficLog.__table__.indexes}
    assert "idx_traffic_logs_upstream_host_ts" not in names
    assert "ix_traffic_logs_is_bot" not in names
