"""What went wrong under the 2026-12-20 attack: one push per event for an already-banned IP,
pushes holding a database connection while they went out (the pool ran dry), and two
parallel "first" AI-agent events for one IP colliding on its unique row."""

import asyncio
import json
from unittest.mock import AsyncMock

import pytest
from app.models.agent_detection import AgentDetection
from app.models.alert import PushSubscription
from app.models.waf import ThreatActor
from app.services import agent_detection_service, threat_service
from app.services.push_service import PushService
from sqlalchemy import func, select

from tests.conftest import TestSessionLocal


@pytest.mark.asyncio
async def test_only_an_escalation_is_announced(db_session, monkeypatch):
    sent = AsyncMock(return_value={"sent": 1})
    monkeypatch.setattr("app.services.push_service.push_service.notify_ip_blocked", sent)
    actor = ThreatActor(ip_address="34.34.226.27", current_status="perm_blocked", threat_score=500)
    db_session.add(actor)
    await db_session.flush()

    await threat_service.apply_response(db_session, actor, "firewall_ban")
    await asyncio.sleep(0)  # let the background push start
    assert actor.current_status == "firewall_banned" and sent.await_count == 1

    # Later events from the same, already banned, IP: nothing new to say.
    for _ in range(5):
        await threat_service.apply_response(db_session, actor, "firewall_ban")
        await threat_service.apply_response(db_session, actor, "perm_block")
    await asyncio.sleep(0)
    assert sent.await_count == 1


@pytest.mark.asyncio
async def test_push_gives_its_connection_back_before_sending(db_session, monkeypatch):
    """Each send is a network round trip; none may run while a database connection is held."""
    from app.core import database

    db_session.add_all(
        PushSubscription(user_id="u1", endpoint=f"https://push.example/{n}", p256dh_key="k", auth_key="a")
        for n in range(3)
    )
    await db_session.commit()
    svc = PushService()
    monkeypatch.setattr(svc, "is_configured", lambda: True)
    checked_out_while_sending = []

    def webpush(**kw):
        checked_out_while_sending.append(database.engine.pool.checkedout())

    svc._webpush = webpush
    for result in (await svc.notify_all(title="t", body="b"), await svc.notify_user("u1", title="t", body="b")):
        assert result == {"sent": 3, "failed": 0, "total": 3}
    assert checked_out_while_sending == [0] * 6


@pytest.mark.asyncio
async def test_parallel_first_events_for_one_agent_make_one_row():
    async def event(n):
        async with TestSessionLocal() as db:
            return await agent_detection_service.record_detection(
                db,
                client_ip="34.96.39.30",
                verdict="confirmed" if n == 3 else "suspected",
                score=10 * n,
                reasons=[f"signal{n}"],
                request_count=n,
                status_4xx_count=0,
                distinct_paths=n,
                ua_families=["curl"],
                request_method="GET",
                request_uri=f"/{n}",
                query_string=None,
                request_headers=None,
                request_body=None,
                user_agent="curl/8",
                host="a.example.test",
                country_code=None,
                country_name=None,
                active_deception_applied=False,
            )

    await asyncio.gather(*(event(n) for n in range(1, 6)))

    async with TestSessionLocal() as db:
        rows = (await db.execute(select(AgentDetection))).scalars().all()
        assert len(rows) == 1
        row = rows[0]
        assert row.verdict == "confirmed" and row.score == 50 and row.confirmed_at is not None
        assert sorted(json.loads(row.reasons)) == [f"signal{n}" for n in range(1, 6)]
        assert (await db.execute(select(func.count()).select_from(AgentDetection))).scalar() == 1
