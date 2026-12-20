"""Security page: attacks worked out from threat events, and what each one got."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from app.models.firewall import FirewallBlocklist, FirewallConnector
from app.models.honeypot import IpEnrichment
from app.models.proxy_host import ProxyHost
from app.models.traffic_log import TrafficLog
from app.models.waf import ThreatActor, ThreatEvent

ATTACKER = "34.34.226.27"
START = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=2)


def _event(ip, seconds, *, category="probe", severity="high", action="blocked"):
    return ThreatEvent(
        client_ip=ip,
        timestamp=START + timedelta(seconds=seconds),
        category=category,
        severity=severity,
        action_taken=action,
        rule_name=f"{category} rule",
        host="a.example.test",
        request_uri="/.env",
    )


def _request(host_id, ip, seconds, *, uri="/", status=200, upstream="10.0.0.5:8080"):
    return TrafficLog(
        id=str(uuid.uuid4()),
        proxy_host_id=host_id,
        timestamp=START + timedelta(seconds=seconds),
        client_ip=ip,
        request_method="GET",
        request_uri=uri,
        status=status,
        upstream_addr=upstream,
        user_agent="curl/8",
    )


@pytest.fixture
async def attack(db_session):
    """One attack in two bursts an hour apart, and a single low event from another IP."""
    host = ProxyHost(
        id=str(uuid.uuid4()),
        domain_names=["a.example.test"],
        forward_scheme="http",
        forward_host="10.0.0.5",
        forward_port=8080,
    )
    db_session.add(host)
    await db_session.flush()
    # Burst 1: 0-20 s. Burst 2: an hour later.
    db_session.add_all([_event(ATTACKER, s) for s in (0, 5, 10, 20)])
    db_session.add_all([_event(ATTACKER, 3600 + s, category="sqli", severity="critical") for s in (0, 1)])
    db_session.add(_event("198.51.100.7", 100, severity="low", action="logged"))
    # Burst 1's requests: 6 reach the app (2 after the block decision at 8 s), 2 decoys, 3 blocked.
    db_session.add_all([_request(host.id, ATTACKER, s, uri="/api") for s in (0, 2, 4, 6, 9, 12)])
    db_session.add_all([_request(host.id, ATTACKER, s, uri="/.env", upstream=None) for s in (1, 3)])
    db_session.add_all([_request(host.id, ATTACKER, s, status=403, upstream=None) for s in (14, 16, 18)])
    # Long after the burst: not part of it.
    db_session.add(_request(host.id, ATTACKER, 1800))
    actor = ThreatActor(
        ip_address=ATTACKER,
        current_status="firewall_banned",
        threat_score=900,
        perm_blocked_at=START + timedelta(seconds=8),
        firewall_banned_at=START + timedelta(seconds=9),
        country_code="JP",
        country_name="Japan",
    )
    db_session.add(actor)
    db_session.add(IpEnrichment(ip_address=ATTACKER, asn="AS396982", as_name="GOOGLE-CLOUD-PLATFORM"))
    router = FirewallConnector(name="GW", connector_type="unifi", host="192.168.0.1", enabled=True)
    edge = FirewallConnector(name="Cloudflare", connector_type="cloudflare", host="api.cloudflare.com", enabled=True)
    db_session.add_all([router, edge])
    await db_session.flush()
    db_session.add_all(
        [
            FirewallBlocklist(
                threat_actor_id=actor.id,
                ip_address=ATTACKER,
                connector_id=router.id,
                status="pushed",
                pushed_at=START + timedelta(seconds=19),
            ),
            FirewallBlocklist(
                threat_actor_id=actor.id,
                ip_address=ATTACKER,
                connector_id=edge.id,
                status="pending",
                error_message="Cloudflare: Authentication error (code 10000)",
            ),
        ]
    )
    await db_session.commit()


@pytest.mark.asyncio
async def test_incidents_are_bursts_with_what_each_got(client, auth_headers, attack):
    r = await client.get("/api/security/incidents?period=24h", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    # Two bursts from the attacker; the single low "logged" event isn't significant.
    assert body["total"] == 2 and body["all_total"] == 3
    later, first = body["items"]
    assert later["categories"] == ["sqli"] and later["severity"] == "critical"
    assert first["ip"] == ATTACKER and first["events"] == 4 and first["severity"] == "high"
    assert (first["requests"], first["reached_app"], first["decoy"], first["blocked"]) == (11, 6, 2, 3)
    assert first["first_blocked_at"].startswith((START + timedelta(seconds=14)).isoformat()[:19])
    assert first["as_name"] == "GOOGLE-CLOUD-PLATFORM" and first["country_code"] == "JP"
    assert sorted((f["firewall"], f["status"]) for f in first["firewalls"]) == [
        ("Cloudflare", "pending"),
        ("GW", "pushed"),
    ]

    r = await client.get("/api/security/incidents?period=24h&significant=false", headers=auth_headers)
    assert r.json()["total"] == 3


@pytest.mark.asyncio
async def test_incident_detail_shows_requests_that_got_through_after_the_block(client, auth_headers, attack):
    params = {"ip": ATTACKER, "start": START.isoformat(), "end": (START + timedelta(seconds=20)).isoformat()}
    r = await client.get("/api/security/incidents/detail", params=params, headers=auth_headers)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["totals"] == {"reached_app": 6, "decoy": 2, "blocked": 3, "other": 0}
    assert d["reached_app_after_block_decided"] == 2  # at 9 and 12 s
    assert d["bucket_seconds"] == 10
    assert {(p["path"], p["outcome"]) for p in d["paths"]} == {
        ("/api", "reached_app"),
        ("/.env", "decoy"),
        ("/", "blocked"),
    }
    assert d["events"][0]["category"] == "probe" and d["user_agents"] == ["curl/8"]

    bad = {**params, "end": (START - timedelta(seconds=1)).isoformat()}
    assert (await client.get("/api/security/incidents/detail", params=bad, headers=auth_headers)).status_code == 400


@pytest.mark.asyncio
async def test_overview_counts_and_firewall_health(client, auth_headers, attack):
    r = await client.get("/api/security/overview?period=24h", headers=auth_headers)
    assert r.status_code == 200, r.text
    o = r.json()
    assert o["incidents"] == 2 and o["incidents_all"] == 3 and o["attacking_ips"] == 2
    assert o["attack_requests_reached_app"] == 6 and o["attack_requests_decoyed"] == 2
    assert o["blocks_new"] == 1 and o["firewall_bans_new"] == 1
    assert o["actors"]["firewall_banned"] == 1
    fw = {f["name"]: f for f in o["firewalls"]}
    assert fw["GW"]["pushed"] == 1 and fw["GW"]["median_push_seconds"] == 10
    assert fw["Cloudflare"]["pending"] == 1 and fw["Cloudflare"]["failing"] == 1
    assert "Authentication error" in fw["Cloudflare"]["last_error"]
    assert o["networks"][0]["asn"] == "AS396982"
    assert {c["category"] for c in o["categories"]} == {"probe", "sqli"}
    assert sum(t["blocked"] + t["logged"] + t["deceived"] for t in o["timeline"]) == 7


@pytest.mark.asyncio
async def test_needs_sign_in(client):
    assert (await client.get("/api/security/overview")).status_code == 401
