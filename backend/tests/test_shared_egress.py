"""Shared exits (Cloudflare WARP / iCloud Private Relay): scored, but never blocked or banned."""

import pytest
from app.core.shared_egress import shared_egress
from sqlalchemy import select


@pytest.mark.parametrize(
    ("ip", "shared"),
    [
        ("104.28.219.140", True),
        ("104.28.0.1", True),
        ("2a09:bac5:5f1c::2", True),
        ("104.29.0.1", False),
        ("34.78.146.102", False),
        ("2a09:bb00::1", False),
        ("not an ip", False),
        (None, False),
    ],
)
def test_shared_ranges(ip, shared):
    assert bool(shared_egress(ip)) is shared


async def test_shared_exit_is_scored_but_never_blocked(db_session):
    from app.models.firewall import FirewallBlocklist
    from app.models.waf import ThreatActor, ThreatEvent, ThreatThreshold
    from app.services.threat_service import record_threat_event

    db_session.add_all(
        [
            ThreatThreshold(name="Warn", threat_score=40, response_action="warn", priority=1),
            ThreatThreshold(name="Block", threat_score=90, response_action="temp_block", priority=2),
            ThreatThreshold(name="Ban", threat_score=150, response_action="firewall_ban", priority=4),
        ]
    )
    await db_session.commit()
    warp, scanner = "104.28.222.16", "34.65.66.225"
    for ip in (warp, scanner):
        for _ in range(3):
            await record_threat_event(
                db=db_session, client_ip=ip, category="edge_probe", severity="high", action_taken="blocked"
            )

    assert len((await db_session.execute(select(ThreatEvent))).scalars().all()) == 6
    actors = {a.ip_address: a for a in (await db_session.execute(select(ThreatActor))).scalars()}
    assert actors[warp].threat_score >= 150  # still scored
    assert actors[warp].current_status == "warned"  # but held at a warning
    assert actors[scanner].current_status == "firewall_banned"
    listed = (await db_session.execute(select(FirewallBlocklist.ip_address))).scalars().all()
    assert listed == [scanner]
