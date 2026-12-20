"""Firewall Sync pushes already-blocked IPs, unblock takes them off, LAN addresses are never pushed."""

import httpx
import pytest
from app.api.routes import firewalls as firewall_routes
from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.models.waf import ThreatActor
from app.services import firewall_service
from app.services.firewall_service import is_bannable
from sqlalchemy import select


class FakeFirewall:
    def __init__(self):
        self.ips: set[str] = set()

    async def add_to_blocklist(self, ip, comment=""):
        self.ips.add(ip)
        return True, "ok"

    async def remove_from_blocklist(self, ip):
        self.ips.discard(ip)
        return True


@pytest.fixture
async def firewall(db_session, monkeypatch):
    fake = FakeFirewall()
    monkeypatch.setattr(firewall_routes, "get_firewall_connector", lambda c: fake)
    monkeypatch.setattr(firewall_service, "get_connector", lambda c: fake)
    connector = FirewallConnector(name="GW", connector_type="unifi", host="192.0.2.10", enabled=True)
    db_session.add(connector)
    await db_session.commit()
    return connector, fake


def test_is_bannable():
    assert is_bannable("34.80.134.110")
    assert is_bannable("2a00:1450:4009:81f::200e")
    for ip in ("192.168.0.1", "10.1.2.3", "172.20.0.5", "127.0.0.1", "::1", "fe80::1", "not-an-ip"):
        assert not is_bannable(ip), ip


@pytest.mark.asyncio
async def test_sync_pushes_already_blocked_actors(client, auth_headers, db_session, firewall):
    connector, fake = firewall
    db_session.add_all(
        [
            ThreatActor(ip_address="34.80.134.110", current_status="perm_blocked"),
            ThreatActor(ip_address="35.198.50.207", current_status="firewall_banned"),
            ThreatActor(ip_address="198.51.100.200", current_status="monitored"),
            # The gateway, seen as the source of all NAT-loopback LAN traffic.
            ThreatActor(ip_address="192.168.0.1", current_status="perm_blocked"),
        ]
    )
    await db_session.commit()

    r = await client.post(f"/api/firewalls/{connector.id}/sync", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert fake.ips == {"34.80.134.110", "35.198.50.207"}
    assert (body["pushed"], body["skipped"], body["errors"]) == (2, 1, 0)

    # A second sync has nothing new to push.
    r = await client.post(f"/api/firewalls/{connector.id}/sync", headers=auth_headers)
    assert r.json()["pushed"] == 0


@pytest.mark.asyncio
async def test_unblock_removes_from_firewall(client, auth_headers, db_session, firewall):
    connector, fake = firewall
    db_session.add(ThreatActor(ip_address="34.80.134.110", current_status="perm_blocked"))
    await db_session.commit()
    await client.post(f"/api/firewalls/{connector.id}/sync", headers=auth_headers)
    assert "34.80.134.110" in fake.ips

    r = await client.post("/api/waf/actors/34.80.134.110/unblock", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["firewalls_removed"] == 1
    assert fake.ips == set()
    db_session.expire_all()
    statuses = (await db_session.execute(select(FirewallBlocklist.status))).scalars().all()
    assert statuses == ["removed"]


@pytest.mark.asyncio
async def test_firewall_ban_refuses_private_addresses(client, auth_headers, firewall):
    _, fake = firewall
    r = await client.post("/api/waf/actors/192.168.0.1/firewall-ban", headers=auth_headers)
    assert r.status_code == 400
    r = await client.post(
        "/api/waf/actors/bulk-firewall-ban", headers=auth_headers, json={"ips": ["34.80.134.110", "10.0.0.1"]}
    )
    assert r.status_code == 400
    assert fake.ips == set()


@pytest.fixture
def push_signal():
    firewall_service._push_wanted.clear()
    yield firewall_service._push_wanted
    firewall_service._push_wanted.clear()


async def _auto_ban(db_session, ip):
    from app.services.threat_service import apply_response

    actor = ThreatActor(ip_address=ip, current_status="monitored", threat_score=260)
    db_session.add(actor)
    await db_session.flush()
    await apply_response(db_session, actor, "firewall_ban")
    return actor


@pytest.mark.asyncio
async def test_auto_ban_wakes_the_firewall_push_on_commit(db_session, firewall, push_signal):
    connector, fake = firewall
    connector_id = connector.id
    await _auto_ban(db_session, "34.34.254.53")
    # Not before the commit: the push task would look before the entry is there.
    assert not push_signal.is_set()
    await db_session.commit()
    assert push_signal.is_set()

    assert await firewall_service.wait_for_push_request(0.1) is True
    assert not push_signal.is_set()
    result = await firewall_service.sync_blocklist(db_session, notify=False)
    assert result == {"synced": 1, "failed": 0}
    assert fake.ips == {"34.34.254.53"}
    db_session.expire_all()
    entry = (await db_session.execute(select(FirewallBlocklist))).scalar_one()
    assert (entry.status, entry.connector_id) == ("pushed", connector_id)


@pytest.mark.asyncio
async def test_rolled_back_ban_does_not_wake_the_push(db_session, firewall, push_signal):
    await _auto_ban(db_session, "34.34.254.53")
    await db_session.rollback()
    await db_session.commit()
    assert not push_signal.is_set()


@pytest.mark.asyncio
async def test_private_address_ban_queues_nothing(db_session, firewall, push_signal):
    await _auto_ban(db_session, "192.168.0.1")
    await db_session.commit()
    assert not push_signal.is_set()
    assert (await db_session.execute(select(FirewallBlocklist))).first() is None


@pytest.mark.asyncio
async def test_wait_for_push_request_times_out(push_signal):
    assert await firewall_service.wait_for_push_request(0.05) is False


@pytest.mark.asyncio
async def test_unreachable_firewall_is_left_alone_for_the_rest_of_the_pass(db_session, firewall, monkeypatch):
    calls = []

    class DownFirewall:
        async def add_to_blocklist(self, ip, comment=""):
            calls.append(ip)
            raise httpx.ConnectTimeout("timed out")

    monkeypatch.setattr(firewall_service, "get_connector", lambda c: DownFirewall())
    ips = [f"34.80.0.{n}" for n in range(1, 7)]
    db_session.add_all(FirewallBlocklist(ip_address=ip, status="pending") for ip in ips)
    await db_session.commit()

    result = await firewall_service.sync_blocklist(db_session, notify=False)
    assert len(calls) == firewall_service.MAX_FAILURES_PER_PASS
    assert result == {"synced": 0, "failed": firewall_service.MAX_FAILURES_PER_PASS}
    db_session.expire_all()
    rows = (await db_session.execute(select(FirewallBlocklist))).scalars().all()
    assert {r.status for r in rows} == {"pending"}
    assert sum(1 for r in rows if r.error_message and "timed out" in r.error_message) == 3
