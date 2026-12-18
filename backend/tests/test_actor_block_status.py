"""Enhancement 16: block from the IP card (temporary or permanent) and the status lookup.

Blocking a LAN gateway (enhancement 15) or a trusted IP is refused: the gateway is every
LAN device that uses a public hostname.
"""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from app.models.agent_detection import AgentDetection
from app.models.setting import Setting
from app.models.waf import ThreatActor
from app.services import agent_detection_service, lan_gateway
from sqlalchemy import select

PUBLIC = "45.79.238.217"


@pytest.fixture(autouse=True)
def _no_nginx():
    with patch("app.api.routes.waf._notify_nginx_reload", new=AsyncMock()):
        yield


async def _actor(db, ip):
    db.expire_all()
    return (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))).scalar_one_or_none()


class TestBlock:
    async def test_temporary_block(self, client, auth_headers, db_session):
        r = await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers, json={"minutes": 1440})
        assert r.status_code == 200, r.text
        assert r.json() == {"status": "blocked", "ip": PUBLIC}
        actor = await _actor(db_session, PUBLIC)
        assert actor.current_status == "temp_blocked"
        left = actor.temp_block_until - datetime.now(UTC)
        assert timedelta(hours=23, minutes=58) < left <= timedelta(hours=24)

    async def test_permanent_block_without_body(self, client, auth_headers, db_session):
        r = await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers)
        assert r.status_code == 200, r.text
        actor = await _actor(db_session, PUBLIC)
        assert actor.current_status == "perm_blocked" and actor.temp_block_until is None
        # A temporary block on top of it, then permanent again.
        await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers, json={"minutes": 60})
        assert (await _actor(db_session, PUBLIC)).current_status == "temp_blocked"
        await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers, json={})
        actor = await _actor(db_session, PUBLIC)
        assert actor.current_status == "perm_blocked" and actor.temp_block_until is None

    async def test_minutes_out_of_range(self, client, auth_headers):
        for minutes in (0, 525_601):
            r = await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers, json={"minutes": minutes})
            assert r.status_code == 422

    async def test_invalid_ip(self, client, auth_headers, db_session):
        r = await client.post("/api/waf/actors/not-an-ip/block", headers=auth_headers)
        assert r.status_code == 422
        assert (await db_session.execute(select(ThreatActor))).first() is None

    async def test_refuses_lan_gateway(self, client, auth_headers, db_session):
        await lan_gateway.save(db_session, ["192.168.0.0/30"])
        r = await client.post("/api/waf/actors/192.168.0.1/block", headers=auth_headers, json={"minutes": 60})
        assert r.status_code == 422
        assert "LAN gateway" in r.json()["detail"]
        assert await _actor(db_session, "192.168.0.1") is None

    async def test_refuses_trusted_ip(self, client, auth_headers, db_session):
        db_session.add(Setting(key="trusted_ips", value=json.dumps(["45.79.0.0/16"])))
        await db_session.commit()
        r = await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers)
        assert r.status_code == 422
        assert "trusted" in r.json()["detail"]

    async def test_private_address_may_be_blocked(self, client, auth_headers, db_session):
        r = await client.post("/api/waf/actors/192.168.0.50/block", headers=auth_headers, json={"minutes": 60})
        assert r.status_code == 200
        assert (await _actor(db_session, "192.168.0.50")).current_status == "temp_blocked"

    async def test_admin_only(self, client, user_auth_headers):
        r = await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=user_auth_headers)
        assert r.status_code == 403


class TestStatus:
    async def test_unknown_ip(self, client, user_auth_headers):
        r = await client.get(f"/api/waf/actors/{PUBLIC}/status", headers=user_auth_headers)
        assert r.status_code == 200
        assert r.json() == {
            "ip": PUBLIC,
            "known": False,
            "current_status": "monitored",
            "temp_block_until": None,
            "threat_score": 0,
            "is_private": False,
            "is_lan_gateway": False,
            "is_trusted": False,
            "can_block": True,
            "can_firewall_ban": True,
            "reason_cannot_block": None,
        }

    async def test_known_temp_blocked(self, client, auth_headers, db_session):
        until = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=2)
        db_session.add(
            ThreatActor(ip_address=PUBLIC, current_status="temp_blocked", temp_block_until=until, threat_score=42)
        )
        await db_session.commit()
        body = (await client.get(f"/api/waf/actors/{PUBLIC}/status", headers=auth_headers)).json()
        assert body["known"] is True and body["current_status"] == "temp_blocked"
        assert body["threat_score"] == 42
        assert datetime.fromisoformat(body["temp_block_until"].replace("Z", "+00:00")) == until
        assert body["temp_block_until"].endswith("Z")

    async def test_expired_temp_block_reads_monitored(self, client, auth_headers, db_session):
        db_session.add(
            ThreatActor(
                ip_address=PUBLIC,
                current_status="temp_blocked",
                temp_block_until=datetime.now(UTC) - timedelta(minutes=1),
                threat_score=7,
            )
        )
        await db_session.commit()
        body = (await client.get(f"/api/waf/actors/{PUBLIC}/status", headers=auth_headers)).json()
        assert body["known"] is True
        assert (body["current_status"], body["temp_block_until"], body["threat_score"]) == ("monitored", None, 7)

    async def test_permanent_and_firewall_states(self, client, auth_headers, db_session):
        db_session.add(ThreatActor(ip_address=PUBLIC, current_status="firewall_banned", threat_score=90))
        await db_session.commit()
        body = (await client.get(f"/api/waf/actors/{PUBLIC}/status", headers=auth_headers)).json()
        assert body["current_status"] == "firewall_banned" and body["temp_block_until"] is None

    async def test_lan_gateway_and_private(self, client, auth_headers, db_session):
        await lan_gateway.save(db_session, ["192.168.0.1"])
        body = (await client.get("/api/waf/actors/192.168.0.1/status", headers=auth_headers)).json()
        assert body["is_private"] is True and body["is_lan_gateway"] is True
        assert body["can_block"] is False and body["can_firewall_ban"] is False
        assert "LAN gateway" in body["reason_cannot_block"]
        other = (await client.get("/api/waf/actors/192.168.0.9/status", headers=auth_headers)).json()
        assert other["can_block"] is True and other["can_firewall_ban"] is False

    async def test_trusted(self, client, auth_headers, db_session):
        db_session.add(Setting(key="trusted_ips", value=json.dumps([PUBLIC])))
        await db_session.commit()
        body = (await client.get(f"/api/waf/actors/{PUBLIC}/status", headers=auth_headers)).json()
        assert body["is_trusted"] is True and body["can_block"] is False and body["can_firewall_ban"] is False

    async def test_invalid_ip(self, client, auth_headers):
        r = await client.get("/api/waf/actors/999.1.1.1/status", headers=auth_headers)
        assert r.status_code == 422

    async def test_actor_detail_route_still_works(self, client, auth_headers, db_session):
        db_session.add(ThreatActor(ip_address=PUBLIC, current_status="monitored"))
        await db_session.commit()
        assert (await client.get(f"/api/waf/actors/{PUBLIC}", headers=auth_headers)).status_code == 200


async def test_autoban_never_bans_a_lan_gateway(db_session):
    """Even a gateway configured with a public address (private ones aren't bannable anyway)."""
    await agent_detection_service.save(
        db_session,
        {
            "agentdef_enabled": True,
            "agentdef_autoban_enabled": True,
            "agentdef_autoban_score": 50,
            "agentdef_autoban_after_minutes": 0,
            "agentdef_autoban_action": "perm_block",
            "agentdef_allowlist": "",
        },
    )
    await lan_gateway.save(db_session, [PUBLIC])
    db_session.add(AgentDetection(client_ip=PUBLIC, verdict="confirmed", score=100))
    db_session.add(ThreatActor(ip_address=PUBLIC, current_status="monitored"))
    await db_session.commit()
    assert await agent_detection_service.maybe_autoban(db_session, PUBLIC) is None
    assert (await _actor(db_session, PUBLIC)).current_status == "monitored"
    # The same IP once it's no longer the gateway is banned.
    await lan_gateway.save(db_session, [])
    assert await agent_detection_service.maybe_autoban(db_session, PUBLIC) == "perm_block"


class TestBlockedList:
    """GET /api/waf/blocked-ips: what the UI marks as blocked wherever an IP appears."""

    async def test_lists_only_what_blocks_now(self, client, auth_headers, db_session):
        now = datetime.now(UTC)
        db_session.add_all(
            [
                ThreatActor(ip_address="1.1.1.1", current_status="perm_blocked", first_seen=now, last_seen=now),
                ThreatActor(ip_address="2.2.2.2", current_status="firewall_banned", first_seen=now, last_seen=now),
                ThreatActor(
                    ip_address="3.3.3.3",
                    current_status="temp_blocked",
                    temp_block_until=now + timedelta(hours=1),
                    first_seen=now,
                    last_seen=now,
                ),
                # An expired temporary block, and an actor only being watched.
                ThreatActor(
                    ip_address="4.4.4.4",
                    current_status="temp_blocked",
                    temp_block_until=now - timedelta(minutes=1),
                    first_seen=now,
                    last_seen=now,
                ),
                ThreatActor(ip_address="5.5.5.5", current_status="monitored", first_seen=now, last_seen=now),
            ]
        )
        await db_session.commit()
        r = await client.get("/api/waf/blocked-ips", headers=auth_headers)
        assert r.status_code == 200, r.text
        rows = {row["ip"]: row for row in r.json()}
        assert set(rows) == {"1.1.1.1", "2.2.2.2", "3.3.3.3"}
        assert rows["1.1.1.1"] == {"ip": "1.1.1.1", "status": "perm_blocked", "until": None}
        assert rows["2.2.2.2"]["status"] == "firewall_banned"
        assert rows["3.3.3.3"]["status"] == "temp_blocked" and rows["3.3.3.3"]["until"].endswith("Z")

    async def test_block_from_card_shows_in_list(self, client, auth_headers):
        await client.post(f"/api/waf/actors/{PUBLIC}/block", headers=auth_headers, json={"minutes": 60})
        r = await client.get("/api/waf/blocked-ips", headers=auth_headers)
        assert [row["ip"] for row in r.json()] == [PUBLIC]

    async def test_needs_login(self, client):
        r = await client.get("/api/waf/blocked-ips")
        assert r.status_code in (401, 403)
