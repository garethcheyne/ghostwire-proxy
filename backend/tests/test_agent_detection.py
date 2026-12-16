"""Tests for the AI-agent detection layer: scorer, settings, recording, honeytokens,
the Lua-facing internal endpoints, and the admin read API."""

import json

from app.models.agent_detection import AgentCapture, AgentDetection, AgentHoneytoken
from app.services import agent_detection_service as svc
from sqlalchemy import select

INTERNAL = {"X-Internal-Auth": "test-internal-token"}


# ── Pure scorer (must stay in sync with proxy/lua/agent_detect.lua) ──────────────────────


def test_score_honeytoken_alone_confirms():
    score, reasons = svc.score_signals({"honeytoken": True})
    assert score == 100
    assert reasons == ["honeytoken"]


def test_score_self_labels_corroborate_but_one_is_only_suspect():
    # Two self-labels together clear the default confirm threshold; one alone does not.
    assert svc.score_signals({"ua_framework": True, "intent_id": True})[0] == 90
    assert svc.score_signals({"ua_framework": True})[0] == 45


def test_score_behavioural_trio():
    score, _ = svc.score_signals({"high_4xx": True, "ua_diversity": True, "machine_tempo": True})
    assert score == 80


def test_score_reasons_strongest_first():
    _, reasons = svc.score_signals({"machine_tempo": True, "honeytoken": True, "high_4xx": True})
    assert reasons == ["honeytoken", "high_4xx", "machine_tempo"]


def test_verdict_thresholds():
    assert svc.verdict_for(100, 40, 80) == "confirmed"
    assert svc.verdict_for(90, 40, 80) == "confirmed"
    assert svc.verdict_for(45, 40, 80) == "suspected"
    assert svc.verdict_for(20, 40, 80) is None


# ── Settings ─────────────────────────────────────────────────────────────────────────────


async def test_settings_default_off(db_session):
    cfg = await svc.load(db_session)
    assert cfg["agentdef_enabled"] is False
    assert cfg["agentdef_active_deception"] is False
    assert cfg["agentdef_adversarial_payload"] is False
    assert cfg["agentdef_suspect_score"] == 40
    assert cfg["agentdef_confirm_score"] == 80


async def test_adversarial_payload_setting_roundtrips(db_session):
    saved = await svc.save(db_session, {"agentdef_adversarial_payload": True})
    assert saved["agentdef_adversarial_payload"] is True
    assert svc.get_config()["agentdef_adversarial_payload"] is True
    assert (await svc.load(db_session))["agentdef_adversarial_payload"] is True


async def test_settings_save_and_refresh(db_session):
    saved = await svc.save(
        db_session,
        {
            "agentdef_enabled": True,
            "agentdef_active_deception": True,
            "agentdef_tarpit_ms": 2000,
            "agentdef_suspect_score": 50,
            "agentdef_confirm_score": 90,
        },
    )
    assert saved["agentdef_enabled"] is True
    assert saved["agentdef_tarpit_ms"] == 2000
    # In-memory config is refreshed by save().
    assert svc.get_config()["agentdef_enabled"] is True
    # And it round-trips from the database.
    assert (await svc.load(db_session))["agentdef_confirm_score"] == 90


# ── record_detection: upsert profile + append capture ───────────────────────────────────


async def test_record_detection_creates_profile_and_capture(db_session):
    await svc.record_detection(
        db_session,
        client_ip="203.0.113.5",
        verdict="suspected",
        score=45,
        reasons=["ua_framework"],
        request_count=3,
        user_agent="artex-enrich/1.0",
        host="app.example.com",
        request_headers={"user-agent": "artex-enrich/1.0", "x-test": "1"},
        request_uri="/.git/config",
    )
    profile = (
        await db_session.execute(select(AgentDetection).where(AgentDetection.client_ip == "203.0.113.5"))
    ).scalar_one()
    assert profile.verdict == "suspected"
    assert profile.score == 45
    assert json.loads(profile.reasons) == ["ua_framework"]

    captures = (
        (await db_session.execute(select(AgentCapture).where(AgentCapture.client_ip == "203.0.113.5"))).scalars().all()
    )
    assert len(captures) == 1
    # Full headers were captured for the operator to inspect.
    assert json.loads(captures[0].request_headers)["x-test"] == "1"


async def test_record_detection_upserts_and_strengthens(db_session):
    await svc.record_detection(
        db_session, client_ip="198.51.100.7", verdict="suspected", score=45, reasons=["ua_framework"]
    )
    await svc.record_detection(
        db_session, client_ip="198.51.100.7", verdict="confirmed", score=100, reasons=["honeytoken"]
    )
    # A later weaker observation must not downgrade the profile.
    await svc.record_detection(
        db_session, client_ip="198.51.100.7", verdict="suspected", score=30, reasons=["machine_tempo"]
    )

    profiles = (
        (await db_session.execute(select(AgentDetection).where(AgentDetection.client_ip == "198.51.100.7")))
        .scalars()
        .all()
    )
    assert len(profiles) == 1  # one profile per IP
    assert profiles[0].verdict == "confirmed"
    assert profiles[0].score == 100  # max kept

    captures = (
        (await db_session.execute(select(AgentCapture).where(AgentCapture.client_ip == "198.51.100.7"))).scalars().all()
    )
    assert len(captures) == 3  # every request captured


# ── Honeytokens ───────────────────────────────────────────────────────────────────────────


async def test_honeytoken_register_list_and_mark_used(db_session):
    added = await svc.register_honeytokens(
        db_session,
        tokens=[{"token": "AKIATESTTOKEN123", "kind": "aws_key"}, {"token": "bearerXYZ", "kind": "bearer"}],
        served_to_ip="203.0.113.9",
    )
    assert added == 2
    # Idempotent: re-registering the same tokens adds nothing.
    assert await svc.register_honeytokens(db_session, tokens=[{"token": "AKIATESTTOKEN123"}]) == 0

    active = await svc.active_honeytokens(db_session)
    assert set(active) == {"AKIATESTTOKEN123", "bearerXYZ"}

    row = await svc.mark_honeytoken_used(
        db_session, token="AKIATESTTOKEN123", used_from_ip="203.0.113.9", used_request_uri="/v1/keys"
    )
    assert row is not None and row.used is True
    # A used token drops out of the active set the Lua watches.
    assert "AKIATESTTOKEN123" not in await svc.active_honeytokens(db_session)
    assert await svc.mark_honeytoken_used(db_session, token="unknown-token") is None


# ── Internal endpoints (called by Lua) ──────────────────────────────────────────────────


async def test_internal_requires_token(client):
    assert (await client.get("/api/internal/agent-detect/config")).status_code == 401
    assert (await client.post("/api/internal/agent-detect/event", json={})).status_code == 401


async def test_internal_config_returns_settings_and_tokens(client, db_session):
    await svc.register_honeytokens(db_session, tokens=[{"token": "watchme123", "kind": "bearer"}])
    res = await client.get("/api/internal/agent-detect/config", headers=INTERNAL)
    assert res.status_code == 200
    body = res.json()
    assert "agentdef_enabled" in body["config"]
    assert "watchme123" in body["honeytokens"]


async def test_internal_event_records_and_marks_honeytoken(client, db_session):
    # A planted token that the detector reports replayed.
    await svc.register_honeytokens(db_session, tokens=[{"token": "replayed-tok", "kind": "bearer"}])

    res = await client.post(
        "/api/internal/agent-detect/event",
        headers=INTERNAL,
        json={
            "client_ip": "192.0.2.44",
            "verdict": "confirmed",
            "score": 100,
            "reasons": ["honeytoken"],
            "request_uri": "/v1/admin",
            "request_headers": {"authorization": "Bearer replayed-tok"},
            "user_agent": "python-requests/2.31",
            "host": "api.example.com",
            "used_honeytoken": "replayed-tok",
            "active_deception_applied": True,
        },
    )
    assert res.status_code == 200
    assert res.json()["verdict"] == "confirmed"

    profile = (
        await db_session.execute(select(AgentDetection).where(AgentDetection.client_ip == "192.0.2.44"))
    ).scalar_one()
    assert profile.verdict == "confirmed"
    assert profile.active_deception_applied is True

    token = (
        await db_session.execute(select(AgentHoneytoken).where(AgentHoneytoken.token == "replayed-tok"))
    ).scalar_one()
    assert token.used is True
    assert token.used_from_ip == "192.0.2.44"


async def test_internal_event_rejects_bad_verdict(client):
    res = await client.post(
        "/api/internal/agent-detect/event",
        headers=INTERNAL,
        json={"client_ip": "192.0.2.1", "verdict": "nonsense", "score": 10},
    )
    assert res.status_code == 422


# ── Admin read API + settings API ────────────────────────────────────────────────────────


async def test_stats_endpoint(client, db_session, auth_headers):
    await svc.record_detection(
        db_session, client_ip="192.0.2.10", verdict="confirmed", score=100, reasons=["honeytoken"]
    )
    await svc.record_detection(
        db_session, client_ip="192.0.2.11", verdict="suspected", score=45, reasons=["ua_framework"]
    )

    res = await client.get("/api/agent-detection/stats", headers=auth_headers)
    assert res.status_code == 200
    body = res.json()
    assert body["total_detections"] == 2
    assert body["confirmed"] == 1
    assert body["suspected"] == 1
    assert len(body["recent"]) == 2


async def test_detections_and_captures_listing(client, db_session, auth_headers):
    await svc.record_detection(
        db_session, client_ip="192.0.2.20", verdict="confirmed", score=100, reasons=["honeytoken"], host="x.example.com"
    )

    detections = (await client.get("/api/agent-detection/detections", headers=auth_headers)).json()
    assert any(d["client_ip"] == "192.0.2.20" for d in detections)

    captures = (
        await client.get("/api/agent-detection/captures", params={"client_ip": "192.0.2.20"}, headers=auth_headers)
    ).json()
    assert len(captures) == 1
    assert captures[0]["host"] == "x.example.com"


async def test_settings_api_roundtrip_and_guard(client, auth_headers):
    # Save through the dedicated endpoint.
    res = await client.put(
        "/api/settings/agent-detection",
        headers=auth_headers,
        json={
            "agentdef_enabled": True,
            "agentdef_active_deception": False,
            "agentdef_tarpit_ms": 1500,
            "agentdef_suspect_score": 40,
            "agentdef_confirm_score": 80,
        },
    )
    assert res.status_code == 200
    assert res.json()["agentdef_enabled"] is True
    assert (await client.get("/api/settings/agent-detection", headers=auth_headers)).json()["agentdef_enabled"] is True

    # The generic /settings/{key} route must refuse agentdef_* keys.
    bad = await client.put("/api/settings/agentdef_enabled", headers=auth_headers, json={"value": "false"})
    assert bad.status_code == 422
