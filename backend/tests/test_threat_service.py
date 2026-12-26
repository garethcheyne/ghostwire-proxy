"""Tests for threat service — recording events, evaluating thresholds, blocking."""

import pytest
from app.models.waf import ThreatActor, ThreatThreshold
from app.services.threat_service import (
    check_ip_blocked,
    record_threat_event,
)
from sqlalchemy import select


class TestRecordThreatEvent:
    """Tests for recording threat events."""

    @pytest.mark.asyncio
    async def test_record_new_event(self, db_session):
        event = await record_threat_event(
            db=db_session,
            client_ip="192.0.2.1",
            category="xss",
            severity="high",
            action_taken="blocked",
            matched_payload="<script>alert(1)</script>",
        )
        assert event is not None
        assert event.client_ip == "192.0.2.1"
        assert event.category == "xss"
        assert event.severity == "high"

    @pytest.mark.asyncio
    async def test_record_event_creates_actor(self, db_session):
        from sqlalchemy import select

        await record_threat_event(
            db=db_session,
            client_ip="10.0.0.1",
            category="sqli",
            severity="critical",
            action_taken="blocked",
        )

        result = await db_session.execute(select(ThreatActor).where(ThreatActor.ip_address == "10.0.0.1"))
        actor = result.scalar_one_or_none()
        assert actor is not None
        assert actor.ip_address == "10.0.0.1"

    @pytest.mark.asyncio
    async def test_record_event_increments_actor_score(self, db_session):
        from sqlalchemy import select

        await record_threat_event(
            db=db_session,
            client_ip="10.0.0.2",
            category="brute_force",
            severity="medium",
            action_taken="logged",
        )
        await record_threat_event(
            db=db_session,
            client_ip="10.0.0.2",
            category="brute_force",
            severity="medium",
            action_taken="logged",
        )

        result = await db_session.execute(select(ThreatActor).where(ThreatActor.ip_address == "10.0.0.2"))
        actor = result.scalar_one_or_none()
        assert actor is not None
        assert actor.total_events >= 2


class TestCheckIpBlocked:
    """Tests for checking if an IP is blocked."""

    @pytest.mark.asyncio
    async def test_unblocked_ip(self, db_session):
        blocked, _reason = await check_ip_blocked(db_session, "192.0.2.100")
        assert blocked is False

    @pytest.mark.asyncio
    async def test_blocked_ip(self, db_session):
        actor = ThreatActor(
            id="actor-1",
            ip_address="192.0.2.200",
            current_status="perm_blocked",
            threat_score=100,
            total_events=10,
        )
        db_session.add(actor)
        await db_session.commit()

        blocked, _reason = await check_ip_blocked(db_session, "192.0.2.200")
        assert blocked is True

    @pytest.mark.asyncio
    async def test_monitored_ip_not_blocked(self, db_session):
        actor = ThreatActor(
            id="actor-2",
            ip_address="192.0.2.201",
            current_status="monitored",
            threat_score=30,
            total_events=5,
        )
        db_session.add(actor)
        await db_session.commit()

        blocked, _reason = await check_ip_blocked(db_session, "192.0.2.201")
        assert blocked is False


class TestUnblockStartsAfresh:
    """An unblocked visitor's next hit is their first: neither the old score nor the old events count."""

    IP = "203.0.113.50"

    async def _hit(self, db):
        await record_threat_event(
            db=db,
            client_ip=self.IP,
            category="probe",
            severity="low",
            action_taken="logged",
            request_uri="/admin",
            request_method="GET",
            host="example.com",
        )

    async def _actor(self, db):
        db.expire_all()
        return (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == self.IP))).scalar_one()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("limit", [{"threat_score": 20}, {"events_count": 2, "time_window_minutes": 15}])
    @pytest.mark.parametrize(
        ("path", "body"),
        [(f"/api/waf/actors/{IP}/unblock", None), ("/api/waf/actors/bulk-unblock", {"ips": [IP]})],
    )
    async def test_next_hit_does_not_block_again(self, client, auth_headers, db_session, limit, path, body):
        db_session.add(
            ThreatThreshold(
                name="t",
                response_action="temp_block",
                temp_block_duration_minutes=60,
                enabled=True,
                priority=1,
                **limit,
            )
        )
        await db_session.commit()
        await self._hit(db_session)
        await self._hit(db_session)
        assert (await self._actor(db_session)).current_status == "temp_blocked"

        r = await client.post(path, headers=auth_headers, json=body)
        assert r.status_code == 200, r.text
        actor = await self._actor(db_session)
        assert (actor.current_status, actor.threat_score, actor.total_events) == ("monitored", 0, 2)

        await self._hit(db_session)
        assert (await self._actor(db_session)).current_status == "monitored"
        await self._hit(db_session)
        assert (await self._actor(db_session)).current_status == "temp_blocked"
