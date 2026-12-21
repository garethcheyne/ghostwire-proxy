"""Enhancement 15: LAN gateway (NAT loopback) traffic is logged as internal.

The setting and its routes, the suggestion, include_internal on the aggregates (rollup
and raw) and the host report, is_internal on the request list, and the rollup re-roll
after the list changes.
"""

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.core.cache import cache_delete_prefix
from app.models.proxy_host import ProxyHost
from app.models.setting import Setting
from app.models.traffic_log import TrafficLog
from app.services import lan_gateway
from app.services import traffic_query as tq
from app.services import traffic_rollup_service as rollup
from sqlalchemy import select, text

from tests.conftest import TestSessionLocal

NOW = datetime.now(UTC).replace(microsecond=0)
GATEWAY = "192.168.0.1"
OUTSIDE = "203.0.113.9"


@pytest.fixture(autouse=True)
async def _settle(monkeypatch):
    # Code that opens its own sessions gets the test engine's (disposed after each test).
    from app.api.routes import analytics as analytics_routes
    from app.services import host_report_service

    monkeypatch.setattr(analytics_routes, "AsyncSessionLocal", TestSessionLocal)
    monkeypatch.setattr(host_report_service, "AsyncSessionLocal", TestSessionLocal)
    monkeypatch.setattr(rollup, "AsyncSessionLocal", TestSessionLocal)
    monkeypatch.setattr("app.core.database.AsyncSessionLocal", TestSessionLocal)
    await cache_delete_prefix("")
    yield
    # A save starts a background re-roll: let it finish before the tables are dropped.
    task = rollup._reroll_task
    if task is not None and not task.done():
        await task


def _log(host_id, minutes_ago, ip, *, status=200, uri="/"):
    return TrafficLog(
        id=str(uuid.uuid4()),
        proxy_host_id=host_id,
        timestamp=NOW - timedelta(minutes=minutes_ago),
        client_ip=ip,
        request_method="GET" if status != 404 else "POST",
        request_uri=uri,
        status=status,
        response_time=30,
        bytes_sent=100,
        bytes_received=10,
        upstream_addr="10.0.0.5:8080",
        country_code=None if ip.startswith(("192.168.", "10.")) else "NZ",
        is_bot=False,
        user_agent="Mozilla/5.0",
    )


@pytest.fixture
async def traffic(db_session):
    """Over two days: 40 outside requests, 30 from the gateway, 6 from 10.0.0.2 and one
    row whose client_ip doesn't parse."""
    host = ProxyHost(
        id=str(uuid.uuid4()),
        domain_names=["a.example.test"],
        forward_scheme="http",
        forward_host="10.0.0.5",
        forward_port=8080,
    )
    db_session.add(host)
    await db_session.flush()
    logs = [_log(host.id, i * 70, OUTSIDE, status=200 if i % 4 else 404) for i in range(40)]
    logs += [_log(host.id, i * 90 + 3, GATEWAY, uri="/api/telemetry") for i in range(30)]
    logs += [_log(host.id, i * 300 + 5, "10.0.0.2") for i in range(6)]
    logs.append(_log(host.id, 11, "unknown"))
    db_session.add_all(logs)
    await db_session.commit()
    return {"host": host, "logs": logs}


async def _store(db, entries):
    """Save the list the way the route does (DB + memory)."""
    return await lan_gateway.save(db, entries)


def _key(rows, dims):
    return sorted((tuple(r[d] for d in dims), r["requests"], r["bytes_sent"], tuple(r["hist"])) for r in rows)


# ── The setting ──────────────────────────────────────────────────────────────────────


class TestValidation:
    def test_normalises_and_dedupes(self):
        assert lan_gateway.validate([" 192.168.0.1 ", "192.168.0.1/32", "10.0.0.1/30", "FD00::1"]) == [
            "192.168.0.1",
            "10.0.0.0/30",
            "fd00::1",
        ]

    def test_rejects_junk(self):
        for bad in (["192.168.0.300"], ["not-an-ip"], [""], [5], "192.168.0.1"):
            with pytest.raises(lan_gateway.LanGatewayError):
                lan_gateway.validate(bad)

    def test_at_most_sixteen(self):
        with pytest.raises(lan_gateway.LanGatewayError):
            lan_gateway.validate([f"10.0.0.{i}" for i in range(17)])
        assert len(lan_gateway.validate([f"10.0.0.{i}" for i in range(16)])) == 16

    def test_stored_value_is_read_leniently(self):
        assert lan_gateway.parse_stored('["192.168.0.1", "junk", 3]') == ["192.168.0.1"]
        assert lan_gateway.parse_stored("not json") == []
        assert lan_gateway.parse_stored(None) == []

    def test_membership(self):
        lan_gateway._set_current(["192.168.0.1", "10.0.0.0/30"])
        assert lan_gateway.is_lan_gateway("192.168.0.1")
        assert lan_gateway.is_lan_gateway("10.0.0.3")
        assert not lan_gateway.is_lan_gateway("10.0.0.4")
        assert not lan_gateway.is_lan_gateway("unknown")
        assert not lan_gateway.is_lan_gateway(None)


class TestRoutes:
    async def test_put_and_get(self, client, auth_headers):
        r = await client.put(
            "/api/settings/network",
            headers=auth_headers,
            json={"lan_gateway_ips": ["192.168.0.1", "10.0.0.1/30", "192.168.0.1"]},
        )
        assert r.status_code == 200, r.text
        assert r.json()["lan_gateway_ips"] == ["192.168.0.1", "10.0.0.0/30"]
        assert lan_gateway.get_list() == ["192.168.0.1", "10.0.0.0/30"]
        r = await client.get("/api/settings/network", headers=auth_headers)
        assert r.status_code == 200
        assert r.json() == {"lan_gateway_ips": ["192.168.0.1", "10.0.0.0/30"], "suggestion": None, "host_gateway": None}

    async def test_saving_takes_gateways_off_trusted_ips(self, client, auth_headers, db_session):
        db_session.add(Setting(key="trusted_ips", value=json.dumps(["203.0.113.7", GATEWAY, "192.168.0.0/24"])))
        await db_session.commit()
        r = await client.put("/api/settings/network", headers=auth_headers, json={"lan_gateway_ips": [GATEWAY]})
        assert r.status_code == 200, r.text
        assert r.json()["removed_from_trusted"] == [GATEWAY]
        db_session.expire_all()
        stored = (await db_session.get(Setting, "trusted_ips")).value
        # A trusted range is never removed, only single addresses.
        assert json.loads(stored) == ["203.0.113.7", "192.168.0.0/24"]

    async def test_invalid_entry_is_422(self, client, auth_headers):
        r = await client.put("/api/settings/network", headers=auth_headers, json={"lan_gateway_ips": ["192.168.0.999"]})
        assert r.status_code == 422
        assert "isn't an IP address" in r.json()["detail"]

    async def test_admin_only(self, client, user_auth_headers):
        r = await client.put("/api/settings/network", headers=user_auth_headers, json={"lan_gateway_ips": []})
        assert r.status_code == 403
        r = await client.get("/api/settings/network", headers=user_auth_headers)
        assert r.status_code == 200 and r.json()["suggestion"] is None

    async def test_generic_routes_refuse_the_key(self, client, auth_headers):
        r = await client.put("/api/settings/lan_gateway_ips", headers=auth_headers, json={"value": '["1.2.3.4"]'})
        assert r.status_code == 422
        assert "/api/settings/network" in r.json()["detail"]
        r = await client.put("/api/settings/", headers=auth_headers, json={"settings": {"lan_gateway_ips": "[]"}})
        assert r.status_code == 422

    async def test_internal_endpoint_serves_the_list(self, client, db_session):
        await _store(db_session, ["192.168.0.1"])
        r = await client.get("/api/internal/lan-gateways", headers={"X-Internal-Auth": "test-internal-token"})
        assert r.status_code == 200 and r.json() == ["192.168.0.1"]
        assert (await client.get("/api/internal/lan-gateways")).status_code == 401


class TestSuggestion:
    async def test_busiest_private_non_docker_address(self, client, auth_headers, db_session, traffic):
        host = traffic["host"].id
        # Docker bridge traffic is busier still, but never suggested.
        db_session.add_all([_log(host, 1, "172.18.0.4") for _ in range(50)])
        await db_session.commit()
        r = await client.get("/api/settings/network", headers=auth_headers)
        # In the last hour: the gateway 1 row (3 min ago), 10.0.0.2 1 row (5 min ago).
        suggestion = r.json()["suggestion"]
        assert suggestion["ip"] in (GATEWAY, "10.0.0.2")
        db_session.add_all([_log(host, 2, GATEWAY) for _ in range(5)])
        await db_session.commit()
        r = await client.get("/api/settings/network", headers=auth_headers)
        assert r.json()["suggestion"] == {"ip": GATEWAY, "requests": 6, "source": "traffic"}

    async def test_already_listed_addresses_are_not_suggested(self, db_session, traffic):
        assert (await lan_gateway.suggest(db_session, [GATEWAY]))["ip"] == "10.0.0.2"
        assert await lan_gateway.suggest(db_session, [GATEWAY, "10.0.0.0/8"]) is None


# ── Queries ───────────────────────────────────────────────────────────────────────────


class TestIncludeInternal:
    async def test_aggregate_raw_and_rollup(self, db_session, traffic):
        await _store(db_session, [GATEWAY])
        await rollup.refresh(session_factory=TestSessionLocal)
        total = len(traffic["logs"])
        f = tq.TrafficFilters(start=NOW - timedelta(days=4))
        fi = tq.TrafficFilters(start=NOW - timedelta(days=4), include_internal=True)
        for use_rollup in (True, False):
            out = tq.merge(await tq.aggregate(db_session, f, use_rollup=use_rollup))
            inc = tq.merge(await tq.aggregate(db_session, fi, use_rollup=use_rollup))
            assert (out["requests"], inc["requests"]) == (total - 30, total), use_rollup
        # Same figures from the rollup as from raw rows, by status and over time.
        for flt in (f, fi):
            for dims, stride in ((["status"], None), (["proxy_host_id"], timedelta(hours=3))):
                names = (["bucket"] if stride else []) + dims
                a = await tq.aggregate(db_session, flt, dims, stride=stride)
                b = await tq.aggregate(db_session, flt, dims, stride=stride, use_rollup=False)
                assert _key(a, names) == _key(b, names)
        methods = {m["value"]: m["requests"] for m in await tq.method_counts(db_session, f)}
        assert sum(methods.values()) == total - 30
        top = await tq.top_raw(db_session, f, "client_ip", limit=10)
        assert GATEWAY not in {t["value"] for t in top}
        top = await tq.top_raw(db_session, fi, "client_ip", limit=10)
        assert GATEWAY in {t["value"] for t in top}

    async def test_cidr_entries_and_unparseable_client_ip(self, db_session, traffic):
        await _store(db_session, ["10.0.0.0/30"])
        await rollup.refresh(session_factory=TestSessionLocal)
        f = tq.TrafficFilters()
        for use_rollup in (True, False):
            rows = await tq.aggregate(db_session, f, use_rollup=use_rollup)
            assert tq.merge(rows)["requests"] == len(traffic["logs"]) - 6
        # The rollup marked exactly the summarised rows from inside the range.
        state = await rollup._state(db_session)
        internal = (
            await db_session.execute(
                text("SELECT coalesce(sum(requests), 0) FROM traffic_rollup_hourly WHERE internal")
            )
        ).scalar()
        expected = (
            await db_session.execute(
                text("SELECT count(*) FROM traffic_logs WHERE client_ip = '10.0.0.2' AND timestamp < :s"), {"s": state}
            )
        ).scalar()
        assert internal == expected > 0

    async def test_empty_list_filters_nothing(self, db_session, traffic):
        rows = await tq.aggregate(db_session, tq.TrafficFilters(), use_rollup=False)
        assert tq.merge(rows)["requests"] == len(traffic["logs"])

    async def test_request_list_flags_internal_rows_and_keeps_them(self, client, auth_headers, db_session, traffic):
        await _store(db_session, [GATEWAY])
        r = await client.get("/api/traffic/", headers=auth_headers, params={"limit": 100})
        assert r.status_code == 200
        rows = r.json()
        assert len(rows) == len(traffic["logs"])
        assert all(row["is_internal"] == (row["client_ip"] == GATEWAY) for row in rows)
        r = await client.get(f"/api/traffic/{rows[0]['id']}", headers=auth_headers)
        assert r.json()["is_internal"] == (rows[0]["client_ip"] == GATEWAY)

    async def test_traffic_and_analytics_routes(self, client, auth_headers, db_session, traffic):
        await _store(db_session, [GATEWAY])
        total = len(traffic["logs"])

        async def overview(**params):
            r = await client.get("/api/traffic/overview", headers=auth_headers, params={"range": "7d", **params})
            assert r.status_code == 200, r.text
            return r.json()["totals"]["requests"]

        assert await overview() == total - 30
        assert await overview(include_internal="true") == total

        async def stats(**params):
            r = await client.get("/api/traffic/stats", headers=auth_headers, params={"days": 7, **params})
            return r.json()

        assert (await stats())["total_requests"] == total - 30
        assert (await stats(include_internal="true"))["total_requests"] == total

        async def dashboard(**params):
            r = await client.get("/api/analytics/dashboard", headers=auth_headers, params={"period": "7d", **params})
            assert r.status_code == 200, r.text
            return r.json()

        d, di = await dashboard(), await dashboard(include_internal="true")
        assert (d["total_requests"], di["total_requests"]) == (total - 30, total)
        assert GATEWAY not in {i["ip"] for i in d["top_ips"]} and GATEWAY in {i["ip"] for i in di["top_ips"]}

        auth = await client.get("/api/analytics/auth-errors", headers=auth_headers, params={"period": "7d"})
        assert auth.status_code == 200
        r = await client.get("/api/analytics/realtime", headers=auth_headers, params={"include_internal": "true"})
        assert r.status_code == 200

    async def test_host_report(self, client, auth_headers, db_session, traffic):
        await _store(db_session, [GATEWAY])
        url = f"/api/reports/hosts/{traffic['host'].id}"
        out = (await client.get(url, headers=auth_headers, params={"period": "7d"})).json()
        inc = (await client.get(url, headers=auth_headers, params={"period": "7d", "include_internal": "true"})).json()
        total = len(traffic["logs"])
        assert out["overview"]["total_requests"] == total - 30
        assert inc["overview"]["total_requests"] == total
        assert GATEWAY not in {v["client_ip"] for v in out["visitors"]["top_ips"]}
        assert GATEWAY in {v["client_ip"] for v in inc["visitors"]["top_ips"]}
        assert "/api/telemetry" not in {p["uri"] for p in out["paths"]["top_paths"]}
        assert out["meta"]["include_internal"] is False and inc["meta"]["include_internal"] is True


# ── Re-roll ───────────────────────────────────────────────────────────────────────────


class TestReroll:
    async def _internal_rows(self, db):
        hourly = (
            await db.execute(text("SELECT internal, sum(requests) FROM traffic_rollup_hourly GROUP BY 1 ORDER BY 1"))
        ).all()
        methods = (
            await db.execute(
                text("SELECT internal, sum(requests) FROM traffic_rollup_method_hourly GROUP BY 1 ORDER BY 1")
            )
        ).all()
        return {bool(k): int(v) for k, v in hourly}, {bool(k): int(v) for k, v in methods}

    async def test_reroll_marks_existing_hours(self, db_session, traffic):
        # Rolled up before any gateway was set (as on the day migration 0026 runs).
        await rollup.refresh(session_factory=TestSessionLocal)
        state = await rollup._state(db_session)
        hourly, _ = await self._internal_rows(db_session)
        assert True not in hourly
        rolled_total = hourly[False]
        rolled_gateway = (
            await db_session.execute(
                text("SELECT count(*) FROM traffic_logs WHERE client_ip = :ip AND timestamp < :s"),
                {"ip": GATEWAY, "s": state},
            )
        ).scalar()
        await db_session.commit()

        # Nothing to do while the saved list is the one applied (empty).
        assert await rollup.ensure_reroll(TestSessionLocal) is False

        # The setting is saved: the summaries no longer match it.
        db_session.add(Setting(key=lan_gateway.KEY, value=json.dumps([GATEWAY])))
        await db_session.commit()
        result = await rollup.reroll(session_factory=TestSessionLocal, pause=0)
        assert result["status"] == "ok" and result["steps"] >= 2

        hourly, methods = await self._internal_rows(db_session)
        assert hourly[True] == rolled_gateway
        assert hourly[False] + hourly[True] == rolled_total
        assert methods.get(True) == rolled_gateway
        assert await rollup.applied_gateways(db_session) == [GATEWAY]
        await db_session.commit()
        assert await rollup.ensure_reroll(TestSessionLocal) is False

        # And the rollup now answers include_internal exactly as the raw rows do.
        lan_gateway._set_current([GATEWAY])
        for inc in (False, True):
            f = tq.TrafficFilters(include_internal=inc)
            a = await tq.aggregate(db_session, f, ["status"])
            b = await tq.aggregate(db_session, f, ["status"], use_rollup=False)
            assert _key(a, ["status"]) == _key(b, ["status"])

    async def test_reroll_stops_when_the_list_changes(self, db_session, traffic, monkeypatch):
        await rollup.refresh(session_factory=TestSessionLocal)
        db_session.add(Setting(key=lan_gateway.KEY, value=json.dumps([GATEWAY])))
        await db_session.commit()
        real_rebuild = rollup.rebuild

        async def rebuild_then_change(db, start, end, gateways=None):
            await real_rebuild(db, start, end, gateways)
            async with TestSessionLocal() as other:
                await other.execute(
                    text("UPDATE settings SET value = :v WHERE key = :k"), {"v": '["10.0.0.2"]', "k": lan_gateway.KEY}
                )
                await other.commit()

        monkeypatch.setattr(rollup, "rebuild", rebuild_then_change)
        result = await rollup.reroll(session_factory=TestSessionLocal, pause=0)
        assert result == {"status": "changed", "steps": 1}
        assert await rollup.applied_gateways(db_session) == []

    async def test_fresh_install_has_nothing_to_reroll(self, db_session):
        assert await rollup.ensure_reroll(TestSessionLocal) is False
        db_session.add(Setting(key=lan_gateway.KEY, value=json.dumps([GATEWAY])))
        await db_session.commit()
        # Nothing summarised yet: only the list is recorded.
        assert await rollup.reroll(session_factory=TestSessionLocal, pause=0) == {"status": "ok", "steps": 0}
        assert await rollup.applied_gateways(db_session) == [GATEWAY]

    async def test_one_reroll_at_a_time(self, db_session, traffic):
        await rollup.refresh(session_factory=TestSessionLocal)
        db_session.add(Setting(key=lan_gateway.KEY, value=json.dumps([GATEWAY])))
        await db_session.commit()
        first = rollup.request_reroll(TestSessionLocal)
        assert rollup.request_reroll(TestSessionLocal) is first
        assert rollup._reroll_again is True
        await first
        assert await rollup.applied_gateways(db_session) == [GATEWAY]


# ── Detection from the host's default gateway ────────────────────────────────────────


@pytest.fixture
def host_gw(monkeypatch):
    from app.core.config import settings

    def set_to(value):
        monkeypatch.setattr(settings, "host_default_gateway", value)

    return set_to


class TestHostGateway:
    def test_only_private_non_docker_addresses_count(self, host_gw):
        for value, expected in (
            ("192.168.0.1", "192.168.0.1"),
            (" 10.1.1.1 ", "10.1.1.1"),
            ("", None),
            ("junk", None),
            ("203.0.113.1", None),
            ("172.17.0.1", None),
        ):
            host_gw(value)
            assert lan_gateway.host_gateway() == expected, value

    async def test_suggested_first_even_with_no_traffic(self, client, auth_headers, host_gw):
        host_gw("192.168.1.254")
        r = await client.get("/api/settings/network", headers=auth_headers)
        assert r.json()["suggestion"] == {"ip": "192.168.1.254", "requests": 0, "source": "host_gateway"}
        assert r.json()["host_gateway"] == "192.168.1.254"

    async def test_nothing_else_suggested_once_listed(self, db_session, traffic, host_gw):
        """10.0.0.2 is busy too, but with the host's gateway known it is a real device on
        another subnet: never offered."""
        host_gw(GATEWAY)
        assert (await lan_gateway.suggest(db_session, []))["source"] == "host_gateway"
        assert await lan_gateway.suggest(db_session, [GATEWAY]) is None


class TestAutoDetect:
    async def test_saved_once_when_outside_visitors_keep_their_address(self, db_session, traffic, host_gw):
        host_gw(GATEWAY)
        db_session.add(Setting(key="trusted_ips", value=json.dumps([GATEWAY, "203.0.113.7"])))
        await db_session.commit()
        assert await lan_gateway.auto_detect(db_session) == GATEWAY
        assert lan_gateway.get_list() == [GATEWAY]
        assert await lan_gateway.load(db_session) == [GATEWAY]
        db_session.expire_all()
        assert json.loads((await db_session.get(Setting, "trusted_ips")).value) == ["203.0.113.7"]
        audit = (
            await db_session.execute(text("SELECT details FROM audit_logs WHERE action = 'lan_gateway_auto_detected'"))
        ).scalar_one()
        assert GATEWAY in audit and "Trusted IPs" in audit
        # Once only: a second pass does nothing.
        assert await lan_gateway.auto_detect(db_session) is None

    async def test_never_overrides_a_saved_list_even_an_empty_one(self, db_session, traffic, host_gw):
        host_gw(GATEWAY)
        await _store(db_session, [])
        assert await lan_gateway.auto_detect(db_session) is None
        assert await lan_gateway.load(db_session) == []

    async def test_waits_for_outside_visitors(self, db_session, host_gw):
        """A router that rewrites every forwarded request's source would make the gateway every
        visitor: with no public addresses seen, nothing is saved."""
        host_gw(GATEWAY)
        host = ProxyHost(
            id=str(uuid.uuid4()),
            domain_names=["b.example.test"],
            forward_scheme="http",
            forward_host="10.0.0.5",
            forward_port=8080,
        )
        db_session.add(host)
        await db_session.flush()
        db_session.add_all([_log(host.id, i, GATEWAY) for i in range(50)])
        db_session.add_all([_log(host.id, i, "100.64.0.9") for i in range(30)])  # CGNAT isn't public
        db_session.add(_log(host.id, 1, "unknown"))
        await db_session.commit()
        assert await lan_gateway.auto_detect(db_session) is None
        assert await lan_gateway.load(db_session) == []

    async def test_needs_a_host_gateway(self, db_session, traffic, host_gw):
        host_gw("")
        assert await lan_gateway.auto_detect(db_session) is None


class TestThreatScoring:
    """The gateway is the whole LAN (NAT loopback): its events are kept but never scored."""

    @pytest.fixture
    def gateway_listed(self):
        before = lan_gateway.get_list()
        lan_gateway._set_current([GATEWAY])
        yield
        lan_gateway._set_current(before)

    async def test_gateway_events_are_kept_but_never_escalate(self, db_session, gateway_listed):
        from app.models.waf import ThreatActor, ThreatEvent, ThreatThreshold
        from app.services.threat_service import record_threat_event

        db_session.add(ThreatThreshold(name="Ban", threat_score=50, response_action="firewall_ban", priority=4))
        await db_session.commit()
        for ip in (GATEWAY, "34.65.66.225"):
            await record_threat_event(
                db=db_session, client_ip=ip, category="honeypot", severity="critical", action_taken="blocked"
            )

        events = (await db_session.execute(select(ThreatEvent.client_ip))).scalars().all()
        assert sorted(events) == sorted([GATEWAY, "34.65.66.225"])
        actors = {a.ip_address: a for a in (await db_session.execute(select(ThreatActor))).scalars()}
        assert GATEWAY not in actors  # no score, no status, no ban
        assert actors["34.65.66.225"].current_status == "firewall_banned"
