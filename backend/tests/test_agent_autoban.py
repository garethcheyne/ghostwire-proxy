"""Auto-ban, the detection-profile fixes, threat-score decay, honeytoken housekeeping and
the cached host lookup -- the changes made after the first live agent test (2026-12-17).

In that test an AI agent was confirmed and deceived, but its stored profile showed 0
requests and only "labyrinth" as a reason, 6,000 honeytoken rows were written, its threat
score reached 372,950 and nothing banned it. These pin the fixes.
"""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.models.agent_detection import AgentDetection, AgentHoneytoken
from app.models.proxy_host import ProxyHost
from app.models.traffic_log import TrafficLog
from app.models.waf import ThreatActor
from app.services import agent_detection_service as svc
from app.services import host_lookup
from app.services.threat_service import apply_response, decayed_score, record_threat_event
from sqlalchemy import select

INTERNAL = {"X-Internal-Auth": "test-internal-token"}

# A publicly routable address: auto-ban never touches private/LAN/documentation ranges.
AGENT_IP = "45.79.10.20"


async def _enable_autoban(db, **overrides):
    values = {
        "agentdef_enabled": True,
        "agentdef_autoban_enabled": True,
        "agentdef_autoban_score": 80,
        "agentdef_autoban_after_minutes": 15,
        "agentdef_autoban_action": "temp_block",
        "agentdef_autoban_minutes": 1440,
        "agentdef_allowlist": "",
    }
    values.update(overrides)
    await svc.save(db, values)


async def _confirmed_agent(db, ip=AGENT_IP, confirmed_minutes_ago=0, score=100):
    """A confirmed detection plus the threat actor the event handler would have made."""
    await svc.record_detection(db, client_ip=ip, verdict="confirmed", score=score, reasons=["labyrinth"])
    await record_threat_event(db=db, client_ip=ip, category="ai_agent", severity="critical", action_taken="deceived")
    profile = (await db.execute(select(AgentDetection).where(AgentDetection.client_ip == ip))).scalar_one()
    profile.confirmed_at = datetime.now(UTC) - timedelta(minutes=confirmed_minutes_ago)
    await db.commit()
    return profile


async def _actor(db, ip=AGENT_IP):
    actor = (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == ip))).scalar_one()
    await db.refresh(actor)
    return actor


# ── Detection profile ────────────────────────────────────────────────────────────────────


async def test_profile_keeps_counters_and_merges_reasons(db_session):
    await svc.record_detection(
        db_session,
        client_ip=AGENT_IP,
        verdict="suspected",
        score=60,
        reasons=["high_4xx", "ua_diversity"],
        request_count=500,
        status_4xx_count=300,
        distinct_paths=200,
        ua_families=["curl", "python"],
    )
    # A deception event carries no counters and other reasons: it must not wipe them.
    profile = await svc.record_detection(
        db_session,
        client_ip=AGENT_IP,
        verdict="confirmed",
        score=100,
        reasons=["labyrinth", "sticky_confirmed"],
        ua_families=["browser"],
    )
    assert profile.verdict == "confirmed"
    assert profile.score == 100
    assert (profile.request_count, profile.status_4xx_count, profile.distinct_paths) == (500, 300, 200)
    assert profile.reasons == '["high_4xx", "ua_diversity", "labyrinth", "sticky_confirmed"]'
    assert profile.ua_families == '["curl", "python", "browser"]'
    assert profile.confirmed_at is not None


async def test_confirmed_at_is_set_once(db_session):
    first = await svc.record_detection(db_session, client_ip=AGENT_IP, verdict="confirmed", score=100, reasons=["x"])
    stamp = first.confirmed_at
    again = await svc.record_detection(db_session, client_ip=AGENT_IP, verdict="confirmed", score=100, reasons=["y"])
    assert again.confirmed_at == stamp


async def test_suspected_profile_has_no_confirmed_at(db_session):
    profile = await svc.record_detection(db_session, client_ip=AGENT_IP, verdict="suspected", score=50, reasons=["x"])
    assert profile.confirmed_at is None


# ── Settings ─────────────────────────────────────────────────────────────────────────────


async def test_autoban_defaults_are_off(db_session):
    cfg = await svc.load(db_session)
    assert cfg["agentdef_autoban_enabled"] is False
    assert cfg["agentdef_autoban_action"] == "temp_block"
    assert cfg["agentdef_autoban_after_minutes"] == 15
    assert cfg["agentdef_allowlist"] == ""


async def test_allowlist_is_validated_and_normalised(db_session):
    saved = await svc.save(db_session, {"agentdef_allowlist": "45.79.238.217, 203.0.113.0/24\n2001:db8::/32"})
    assert saved["agentdef_allowlist"] == "45.79.238.217/32\n203.0.113.0/24\n2001:db8::/32"
    with pytest.raises(ValueError, match="not-an-ip"):
        await svc.save(db_session, {"agentdef_allowlist": "45.79.238.217, not-an-ip"})


async def test_bad_action_is_refused(db_session):
    with pytest.raises(ValueError, match="agentdef_autoban_action"):
        await svc.save(db_session, {"agentdef_autoban_action": "nuke"})


async def test_invalid_save_writes_nothing(db_session):
    await svc.save(db_session, {"agentdef_autoban_minutes": 60})
    with pytest.raises(ValueError, match="agentdef_autoban_action"):
        await svc.save(db_session, {"agentdef_autoban_minutes": 5, "agentdef_autoban_action": "nuke"})
    assert (await svc.load(db_session))["agentdef_autoban_minutes"] == 60


def test_is_allowlisted():
    raw = "45.79.238.217/32\n203.0.113.0/24"
    assert svc.is_allowlisted("45.79.238.217", raw)
    assert svc.is_allowlisted("203.0.113.77", raw)
    assert not svc.is_allowlisted("45.79.238.218", raw)
    assert not svc.is_allowlisted("2001:db8::1", raw)  # different family never matches
    assert svc.is_allowlisted("garbage", raw)  # unreadable: never ban it


async def test_settings_api_saves_only_sent_fields(client, auth_headers, db_session):
    await svc.save(db_session, {"agentdef_autoban_enabled": True, "agentdef_autoban_minutes": 90})
    # An older client that only knows the original six fields...
    res = await client.put(
        "/api/settings/agent-detection",
        headers=auth_headers,
        json={"agentdef_enabled": True, "agentdef_tarpit_ms": 900},
    )
    assert res.status_code == 200, res.text
    body = res.json()
    # ...doesn't switch auto-ban off or reset its settings.
    assert body["agentdef_autoban_enabled"] is True
    assert body["agentdef_autoban_minutes"] == 90
    assert body["agentdef_tarpit_ms"] == 900


async def test_settings_api_rejects_bad_allowlist(client, auth_headers):
    res = await client.put(
        "/api/settings/agent-detection",
        headers=auth_headers,
        json={"agentdef_allowlist": "10.0.0.0/8, bogus"},
    )
    assert res.status_code == 422
    assert "bogus" in res.text


# ── Auto-ban ─────────────────────────────────────────────────────────────────────────────


async def test_autoban_waits_out_the_observation_window(db_session):
    await _enable_autoban(db_session)
    await _confirmed_agent(db_session, confirmed_minutes_ago=5)
    assert await svc.maybe_autoban(db_session, AGENT_IP) is None
    assert (await _actor(db_session)).current_status == "monitored"


async def test_autoban_bans_after_the_window(db_session):
    await _enable_autoban(db_session)
    await _confirmed_agent(db_session, confirmed_minutes_ago=20)

    assert await svc.maybe_autoban(db_session, AGENT_IP) == "temp_block"

    actor = await _actor(db_session)
    assert actor.current_status == "temp_blocked"
    remaining = actor.temp_block_until - datetime.now(UTC)
    assert timedelta(minutes=1430) < remaining <= timedelta(minutes=1440)
    profile = (
        await db_session.execute(select(AgentDetection).where(AgentDetection.client_ip == AGENT_IP))
    ).scalar_one()
    assert profile.banned_at is not None

    # Already blocked: nothing more to do.
    assert await svc.maybe_autoban(db_session, AGENT_IP) is None


async def test_autoban_rebans_after_a_temp_block_expires(db_session):
    await _enable_autoban(db_session)
    await _confirmed_agent(db_session, confirmed_minutes_ago=60)
    assert await svc.maybe_autoban(db_session, AGENT_IP) == "temp_block"

    actor = await _actor(db_session)
    actor.temp_block_until = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.commit()

    # Back after the block ran out: banned again on its next detection.
    assert await svc.maybe_autoban(db_session, AGENT_IP) == "temp_block"
    assert (await _actor(db_session)).temp_block_until > datetime.now(UTC)


@pytest.mark.parametrize("action", ["perm_block", "firewall_ban"])
async def test_autoban_other_actions(db_session, action):
    await _enable_autoban(db_session, agentdef_autoban_action=action, agentdef_autoban_after_minutes=0)
    await _confirmed_agent(db_session)
    assert await svc.maybe_autoban(db_session, AGENT_IP) == action
    assert (await _actor(db_session)).current_status == {
        "perm_block": "perm_blocked",
        "firewall_ban": "firewall_banned",
    }[action]


async def test_autoban_off_does_nothing(db_session):
    await _enable_autoban(db_session, agentdef_autoban_enabled=False, agentdef_autoban_after_minutes=0)
    await _confirmed_agent(db_session)
    assert await svc.maybe_autoban(db_session, AGENT_IP) is None


async def test_autoban_needs_the_ban_score(db_session):
    await _enable_autoban(db_session, agentdef_autoban_score=120, agentdef_autoban_after_minutes=0)
    await _confirmed_agent(db_session, score=100)
    assert await svc.maybe_autoban(db_session, AGENT_IP) is None


async def test_autoban_never_bans_the_allowlist(db_session):
    await _enable_autoban(db_session, agentdef_allowlist="45.79.10.0/24", agentdef_autoban_after_minutes=0)
    await _confirmed_agent(db_session)
    assert await svc.maybe_autoban(db_session, AGENT_IP) is None


@pytest.mark.parametrize("ip", ["192.168.0.1", "10.1.2.3", "127.0.0.1", "203.0.113.9"])
async def test_autoban_never_bans_private_or_reserved(db_session, ip):
    # 192.168.0.1 is the router: every LAN client reaching the proxy by its public name
    # arrives as it (NAT loopback). Banning it would cut off the LAN.
    await _enable_autoban(db_session, agentdef_autoban_after_minutes=0)
    await _confirmed_agent(db_session, ip=ip)
    assert await svc.maybe_autoban(db_session, ip) is None


async def test_event_endpoint_bans_and_blocklist_lists_it(client, db_session):
    await _enable_autoban(db_session, agentdef_autoban_after_minutes=0)
    res = await client.post(
        "/api/internal/agent-detect/event",
        headers=INTERNAL,
        json={
            "client_ip": AGENT_IP,
            "verdict": "confirmed",
            "score": 100,
            "reasons": ["labyrinth"],
            "request_method": "GET",
            "request_uri": "/admin/vault/keys",
            "active_deception_applied": True,
        },
    )
    assert res.status_code == 200, res.text
    assert res.json()["banned"] == "temp_block"

    blocked = (await client.get("/api/internal/blocked-ips", headers=INTERNAL)).json()
    assert AGENT_IP in {b["ip"] for b in blocked}


async def test_event_endpoint_does_not_ban_when_off(client, db_session):
    res = await client.post(
        "/api/internal/agent-detect/event",
        headers=INTERNAL,
        json={"client_ip": AGENT_IP, "verdict": "confirmed", "score": 100, "reasons": ["labyrinth"]},
    )
    assert res.status_code == 200
    assert res.json()["banned"] is None


# ── Threat actors: re-block and decay ────────────────────────────────────────────────────


async def test_expired_temp_block_can_be_applied_again(db_session):
    await record_threat_event(
        db=db_session, client_ip=AGENT_IP, category="sqli", severity="high", action_taken="blocked"
    )
    actor = await _actor(db_session)
    actor.current_status = "temp_blocked"
    actor.temp_block_until = datetime.now(UTC) - timedelta(hours=1)
    await db_session.commit()

    await apply_response(db_session, actor, "temp_block", 30)
    assert actor.temp_block_until > datetime.now(UTC)


async def test_live_temp_block_is_not_shortened(db_session):
    await record_threat_event(
        db=db_session, client_ip=AGENT_IP, category="sqli", severity="high", action_taken="blocked"
    )
    actor = await _actor(db_session)
    until = datetime.now(UTC) + timedelta(hours=5)
    actor.current_status = "temp_blocked"
    actor.temp_block_until = until
    await db_session.commit()

    await apply_response(db_session, actor, "temp_block", 30)
    assert actor.temp_block_until == until


def test_decayed_score_reference():
    now = datetime.now(UTC)
    assert decayed_score(1000, now, now) == 1000
    assert decayed_score(1000, now - timedelta(hours=24), now) == 500
    assert decayed_score(1000, now - timedelta(hours=48), now) == 250
    assert decayed_score(0, now - timedelta(hours=48), now) == 0
    assert decayed_score(1000, None, now) == 1000


async def test_threat_score_decays_while_quiet(db_session):
    await record_threat_event(
        db=db_session, client_ip=AGENT_IP, category="sqli", severity="high", action_taken="blocked"
    )
    actor = await _actor(db_session)
    actor.threat_score = 400
    actor.last_seen = datetime.now(UTC) - timedelta(hours=48)
    await db_session.commit()

    # Two half-lives quiet: 400 -> 100, plus this critical event's 100.
    await record_threat_event(
        db=db_session, client_ip=AGENT_IP, category="sqli", severity="critical", action_taken="blocked"
    )
    assert 199 <= (await _actor(db_session)).threat_score <= 200


async def test_threat_score_still_climbs_under_sustained_attack(db_session):
    for _ in range(5):
        await record_threat_event(
            db=db_session, client_ip=AGENT_IP, category="sqli", severity="high", action_taken="blocked"
        )
    assert (await _actor(db_session)).threat_score == 250  # 5 x 50: milliseconds apart, no loss


# ── Honeytokens ──────────────────────────────────────────────────────────────────────────


async def test_active_honeytokens_newest_first_and_purge(db_session):
    now = datetime.now(UTC)
    db_session.add_all(
        [
            AgentHoneytoken(token="old-unused", kind="bearer", served_at=now - timedelta(days=40)),
            AgentHoneytoken(token="old-used", kind="bearer", served_at=now - timedelta(days=40), used=True),
            AgentHoneytoken(token="mid", kind="bearer", served_at=now - timedelta(days=2)),
            AgentHoneytoken(token="new", kind="bearer", served_at=now),
        ]
    )
    await db_session.commit()

    assert await svc.active_honeytokens(db_session, limit=2) == ["new", "mid"]

    assert await svc.purge_stale_honeytokens(db_session) == 1
    left = set((await db_session.execute(select(AgentHoneytoken.token))).scalars().all())
    # The replayed one is evidence and stays, however old.
    assert left == {"old-used", "mid", "new"}


# ── Cached host lookup for the traffic log ───────────────────────────────────────────────


async def _host(db, *domains):
    host = ProxyHost(id=str(uuid.uuid4()), domain_names=list(domains), forward_host="10.0.0.5", forward_port=8080)
    db.add(host)
    await db.commit()
    return host


async def _log(client, host):
    return await client.post(
        "/api/internal/traffic/log",
        headers=INTERNAL,
        json={
            "timestamp": 1790000000,
            "client_ip": "203.0.113.9",
            "method": "GET",
            "uri": "/",
            "host": host,
            "status_code": 200,
            "response_time_ms": 12.0,
        },
    )


async def test_traffic_log_finds_hosts_through_the_cache(client, db_session, monkeypatch):
    a = await _host(db_session, "a.example.com", "www.a.example.com")
    assert (await _log(client, "www.a.example.com")).json()["status"] == "logged"

    # A host added after the map was built is found at once (a miss reloads the map).
    monkeypatch.setattr(host_lookup, "MISS_RELOAD_SECONDS", 0)
    b = await _host(db_session, "b.example.com")
    assert (await _log(client, "b.example.com")).json()["status"] == "logged"

    # Host header case doesn't matter.
    assert (await _log(client, "A.Example.COM")).json()["status"] == "logged"
    assert (await _log(client, "nope.example.com")).json()["status"] == "skipped"

    rows = (await db_session.execute(select(TrafficLog.proxy_host_id))).scalars().all()
    assert sorted(rows) == sorted([a.id, b.id, a.id])


async def test_unknown_hosts_do_not_reload_on_every_request(db_session, monkeypatch):
    await _host(db_session, "a.example.com")
    calls = 0
    real = host_lookup._reload

    async def counting(db):
        nonlocal calls
        calls += 1
        await real(db)

    monkeypatch.setattr(host_lookup, "_reload", counting)
    for i in range(20):
        assert await host_lookup.host_id_for(db_session, f"junk{i}.example.com") is None
    assert calls == 1
