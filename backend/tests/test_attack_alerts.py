"""Warnings that the sites are under attack or an attack is suspected (attack_alerts).

Production saw 7,035 high/critical threat events on 2026-12-16: one push per event would have
buzzed the operator's phone thousands of times. These pin the limits, the AI-agent alert, the
opt-outs and the banner's status.
"""

import contextlib
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from app.models.agent_detection import AgentDetection
from app.models.alert import AlertPreference, PushSubscription
from app.models.waf import ThreatActor, ThreatEvent
from app.services import agent_detection_service, attack_alerts
from app.services.threat_service import record_threat_event

INTERNAL = {"X-Internal-Auth": "test-internal-token"}
AGENT_IP = "45.79.10.21"


@pytest.fixture(autouse=True)
async def _fresh_limits():
    """Every test starts with no alert sent yet (the limits live in Redis)."""
    attack_alerts._local_claims.clear()
    attack_alerts._local_suppressed = 0
    try:
        client = await attack_alerts.get_redis()
        keys = [k async for k in client.scan_iter(match="gwp:alert:*")]
        if keys:
            await client.delete(*keys)
    except Exception:
        pass


def _kind(decision):
    return decision["alert"][0] if decision else None


class TestThreatLimits:
    async def test_once_per_ip_and_once_per_window(self):
        first = await attack_alerts.check_threat("203.0.113.1", "sqli", "high", "e1")
        assert _kind(first) == "threat_detected"
        assert "SQL injection from 203.0.113.1" in first["alert"][3]
        # The same IP again: nothing. Another IP inside the window: held back and counted.
        assert await attack_alerts.check_threat("203.0.113.1", "sqli", "critical", "e2") is None
        assert await attack_alerts.check_threat("203.0.113.2", "xss", "high", "e3") is None
        assert await attack_alerts.check_threat("203.0.113.3", "xss", "high", "e4") is None
        # The window ends: the next new IP is sent, saying how many were held back.
        attack_alerts._local_claims.pop("threat:global", None)
        with contextlib.suppress(Exception):
            await (await attack_alerts.get_redis()).delete("gwp:alert:threat:global")
        nxt = await attack_alerts.check_threat("203.0.113.4", "rce", "critical", "e5")
        assert nxt["alert"][5]["also"] == 2
        assert "And 2 more attacking IPs since the last alert." in nxt["alert"][3]
        assert nxt["alert"][6] is True  # critical stays on screen

    async def test_low_severity_and_ai_agents_skipped(self):
        assert await attack_alerts.check_threat("203.0.113.5", "sqli", "medium", None) is None
        # AI agents have their own alert.
        assert await attack_alerts.check_threat("203.0.113.5", "ai_agent", "critical", None) is None

    async def test_limits_hold_without_redis(self):
        with patch.object(attack_alerts, "get_redis", AsyncMock(side_effect=ConnectionError("down"))):
            assert await attack_alerts.claim("x", timedelta(minutes=1)) is True
            assert await attack_alerts.claim("x", timedelta(minutes=1)) is False


class TestAgentAlert:
    async def _check(self, previous, verdict, **kw):
        args = {
            "client_ip": AGENT_IP,
            "previous_verdict": previous,
            "verdict": verdict,
            "score": 50,
            "host": "shop.example.com",
            "country_code": "US",
            "allowlisted": False,
            "banned": None,
        }
        args.update(kw)
        return await attack_alerts.check_agent(**args)

    async def test_new_suspected_then_confirmed(self):
        first = await self._check(None, "suspected")
        assert first["alert"][2] == "Suspected attack: AI agent"
        assert first["alert"][3] == f"{AGENT_IP} (US) on shop.example.com, score 50."
        assert first["alert"][5]["url"] == "/dashboard/agent-detection"
        # More events from the same suspected agent: quiet.
        assert await self._check("suspected", "suspected") is None
        confirmed = await self._check("suspected", "confirmed", score=100, banned="temp_block")
        assert confirmed["alert"][2] == "AI agent confirmed"
        assert confirmed["alert"][1] == "critical"
        assert confirmed["alert"][3].endswith("Auto-banned.")
        assert await self._check("confirmed", "confirmed") is None

    async def test_once_per_stage_a_day(self):
        assert await self._check(None, "confirmed") is not None
        # The profile was removed and the IP came back the same day: not announced twice.
        assert await self._check(None, "confirmed") is None

    async def test_allowlisted_runner_said_to_be_yours(self):
        d = await self._check(None, "suspected", allowlisted=True)
        assert "never-ban list" in d["alert"][3]

    async def test_endpoint_announces_new_and_confirmed(self, client):
        sent = AsyncMock()
        body = {"client_ip": AGENT_IP, "score": 50, "reasons": ["burst"], "host": "a.example.com"}
        with patch.object(attack_alerts, "send", sent):
            await client.post(
                "/api/internal/agent-detect/event", headers=INTERNAL, json={**body, "verdict": "suspected"}
            )
            await client.post(
                "/api/internal/agent-detect/event", headers=INTERNAL, json={**body, "verdict": "suspected"}
            )
            await client.post(
                "/api/internal/agent-detect/event",
                headers=INTERNAL,
                json={**body, "verdict": "confirmed", "score": 100},
            )
        decisions = [c.args[0] for c in sent.await_args_list if c.args[0] and c.args[0]["alert"][0] == "agent_detected"]
        assert [d["alert"][5]["verdict"] for d in decisions] == ["suspected", "confirmed"]


class TestUnderAttack:
    async def test_threshold_then_cooldown(self, db_session):
        now = datetime.now(UTC)
        db_session.add_all(
            [
                ThreatEvent(client_ip=f"198.51.100.{i % 3}", category="sqli", severity="high", timestamp=now)
                for i in range(attack_alerts.UNDER_ATTACK_EVENTS_PER_MINUTE)
            ]
        )
        await db_session.commit()
        d = await attack_alerts.check_under_attack(db_session)
        assert d["alert"][0] == "under_attack"
        assert d["alert"][2] == "Under attack"
        assert "60 threat events in the last minute, mostly SQL injection." in d["alert"][3]
        assert await attack_alerts.check_under_attack(db_session) is None

    async def test_quiet_below_threshold(self, db_session):
        db_session.add(ThreatEvent(client_ip="198.51.100.9", category="sqli", severity="high"))
        await db_session.commit()
        assert await attack_alerts.check_under_attack(db_session) is None

    async def test_threat_events_go_through_the_limits(self, db_session):
        sent = AsyncMock()
        with patch.object(attack_alerts, "send", sent):
            for _ in range(3):
                await record_threat_event(
                    db=db_session, client_ip="203.0.113.9", category="sqli", severity="high", action_taken="blocked"
                )
        kinds = [_kind(c.args[0]) for c in sent.await_args_list]
        assert kinds.count("threat_detected") == 1


class TestSend:
    async def test_opted_out_users_skipped_and_channels_used(self, db_session):
        user_id = "00000000-0000-0000-0000-0000000000a1"
        db_session.add(
            PushSubscription(user_id=user_id, endpoint="https://push.invalid/1", p256dh_key="k", auth_key="a")
        )
        db_session.add(AlertPreference(user_id=user_id, alert_type="agent_detected", enabled=False))
        await db_session.commit()
        notify = AsyncMock(return_value={"sent": 0, "failed": 0, "total": 0})
        dispatch = AsyncMock(return_value={})
        with (
            patch("app.services.push_service.push_service.notify_all", notify),
            patch("app.services.alert_service.dispatch_alert", dispatch),
        ):
            await attack_alerts.send({"alert": ("agent_detected", "high", "T", "B", "agent", {"url": "/x"}, False)})
        assert notify.await_args.kwargs["exclude_user_ids"] == {user_id}
        assert notify.await_args.kwargs["notification_type"] == "agent"
        assert notify.await_args.kwargs["urgent"] is True
        assert dispatch.await_args.kwargs["skip_push"] is True


class TestStatus:
    async def test_none(self, client, auth_headers):
        r = await client.get("/api/waf/attack-status", headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json() == {"level": "none", "attack": None, "agents": [], "agent_count": 0}

    async def test_attack_and_agents(self, db_session):
        now = datetime.now(UTC)
        db_session.add_all(
            [
                ThreatEvent(
                    client_ip="198.51.100.1", category="xss", severity="high", timestamp=now - timedelta(minutes=2)
                )
                for _ in range(attack_alerts.UNDER_ATTACK_EVENTS_PER_MINUTE)
            ]
        )
        db_session.add_all(
            [
                AgentDetection(client_ip="45.79.1.1", verdict="suspected", score=50, last_seen=now, first_seen=now),
                AgentDetection(client_ip="45.79.1.2", verdict="confirmed", score=100, last_seen=now, first_seen=now),
                # Blocked already, and one seen long ago: neither is current.
                AgentDetection(client_ip="45.79.1.3", verdict="confirmed", score=100, last_seen=now, first_seen=now),
                AgentDetection(
                    client_ip="45.79.1.4",
                    verdict="confirmed",
                    score=100,
                    last_seen=now - timedelta(hours=2),
                    first_seen=now,
                ),
                ThreatActor(ip_address="45.79.1.3", current_status="firewall_banned", first_seen=now, last_seen=now),
            ]
        )
        await db_session.commit()
        await agent_detection_service.save(db_session, {"agentdef_allowlist": "45.79.1.1/32"})
        status = await attack_alerts.attack_status(db_session)
        assert status["level"] == "attack"
        assert status["attack"]["peak_events_per_minute"] >= attack_alerts.UNDER_ATTACK_EVENTS_PER_MINUTE
        assert status["attack"]["category_text"] == "cross-site scripting"
        assert [a["ip"] for a in status["agents"]] == ["45.79.1.2", "45.79.1.1"]  # confirmed first
        assert [a["allowlisted"] for a in status["agents"]] == [False, True]

    async def test_suspected_without_attack(self, db_session):
        now = datetime.now(UTC)
        db_session.add(
            AgentDetection(client_ip="45.79.1.5", verdict="suspected", score=45, last_seen=now, first_seen=now)
        )
        await db_session.commit()
        status = await attack_alerts.attack_status(db_session)
        assert status["level"] == "suspected" and status["attack"] is None and status["agent_count"] == 1


class TestUrgency:
    """Security alerts go out as Urgency: high; nothing goes out with a 0 s lifetime (dropped if
    the phone is asleep at that moment)."""

    async def _sent_with(self, urgent):
        from app.models.alert import PushSubscription as Sub
        from app.services import push_service as ps

        calls = []
        svc = ps.PushService()
        svc._webpush = lambda **kw: calls.append(kw)
        sub = Sub(id="s1", user_id="u", endpoint="https://web.push.apple.com/x", p256dh_key="k", auth_key="a")
        with (
            patch.object(ps.settings, "vapid_public_key", "pub"),
            patch.object(ps.settings, "vapid_private_key", "priv"),
        ):
            assert await svc._send_to_subscription(sub, {"title": "t"}, urgent=urgent) is True
        return calls[0]

    async def test_urgent(self):
        from app.services.push_service import URGENT_TTL_SECONDS

        kw = await self._sent_with(True)
        assert kw["headers"] == {"Urgency": "high"}
        assert kw["ttl"] == URGENT_TTL_SECONDS > 0

    async def test_normal_still_kept_a_while(self):
        kw = await self._sent_with(False)
        assert kw["headers"] == {"Urgency": "normal"}
        assert kw["ttl"] >= 3600
