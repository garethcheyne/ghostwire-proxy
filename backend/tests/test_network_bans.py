"""Banned networks (ASNs): the API, the safety checks, suggestions, the proxy's list, Cloudflare."""

from datetime import UTC, datetime, timedelta

import pytest
from app.models.audit_log import AuditLog
from app.models.auth import AuthSession
from app.models.firewall import FirewallConnector
from app.models.honeypot import IpEnrichment
from app.models.known_ip import KnownIp
from app.models.network_ban import NetworkBan
from app.models.waf import ThreatActor
from app.services import network_ban
from sqlalchemy import select

from tests.conftest import TestSessionLocal
from tests.test_cloudflare_firewall import cloudflare  # noqa: F401  (fixture)

INTERNAL = {"X-Internal-Auth": "test-internal-token"}
GOOGLE_CLOUD = 396982


@pytest.fixture(autouse=True)
def no_asn_database(monkeypatch):
    """Answers come from the IP lookups (ip_enrichments), whatever the host has in /data/geoip."""
    monkeypatch.setattr(network_ban, "lookup_asn", lambda ip: (None, None))


async def _attackers(db, asn, name, ips, status="perm_blocked"):
    now = datetime.now(UTC)
    for ip in ips:
        db.add(ThreatActor(ip_address=ip, current_status=status, total_events=10, threat_score=100, last_seen=now))
        db.add(IpEnrichment(ip_address=ip, asn=f"AS{asn}", as_name=name))
    await db.commit()


def test_parse_asn():
    assert [network_ban.parse_asn(v) for v in (15169, "15169", "AS15169", "as15169 Google LLC")] == [15169] * 4
    assert network_ban.parse_asn("Google") is None and network_ban.parse_asn(0) is None
    # Addresses, ranges and ports are not AS numbers with something after them.
    for not_asn in ("203.0.113.0/24", "2001:db8::/32", "300.1.1.1", "1.2.3.4:443", "15169x", True):
        assert network_ban.parse_asn(not_asn) is None, not_asn
    assert network_ban.is_reserved(64512) and network_ban.is_reserved(4200000001) and not network_ban.is_reserved(15169)


@pytest.mark.asyncio
async def test_ban_by_number_or_by_address_and_unban(client, auth_headers, db_session):
    await _attackers(db_session, GOOGLE_CLOUD, "Google Cloud", ["34.34.226.27", "34.96.39.30"])

    r = await client.post(
        "/api/network-bans/", json={"asn": "34.34.226.27", "reason": "scanners"}, headers=auth_headers
    )
    assert r.status_code == 201, r.text
    assert r.json()["asn"] == GOOGLE_CLOUD and r.json()["name"] == "Google Cloud"
    again = await client.post("/api/network-bans/", json={"asn": f"AS{GOOGLE_CLOUD}"}, headers=auth_headers)
    assert again.status_code == 409

    listing = (await client.get("/api/network-bans/", headers=auth_headers)).json()
    [item] = listing["items"]
    assert (item["asn"], item["ips"], item["blocked_ips"], item["events"]) == (GOOGLE_CLOUD, 2, 2, 20)
    assert item["reason"] == "scanners" and item["created_by"]

    assert (await client.delete(f"/api/network-bans/{item['id']}", headers=auth_headers)).status_code == 204
    assert (await client.get("/api/network-bans/", headers=auth_headers)).json()["items"] == []
    async with TestSessionLocal() as db:
        actions = (await db.execute(select(AuditLog.action).order_by(AuditLog.timestamp))).scalars().all()
    assert "network_banned" in actions and "network_unbanned" in actions


@pytest.mark.asyncio
async def test_bans_that_would_lock_you_out_are_refused(client, auth_headers, db_session, admin_user):
    assert (await client.post("/api/network-bans/", json={"asn": 64512}, headers=auth_headers)).status_code == 422
    assert (await client.post("/api/network-bans/", json={"asn": "nonsense"}, headers=auth_headers)).status_code == 422

    # A trusted Known IP on the network.
    db_session.add(IpEnrichment(ip_address="203.86.201.144", asn="AS9790", as_name="One NZ"))
    db_session.add(KnownIp(ip_address="203.86.201.144", label="Head office", trusted=True))
    await db_session.commit()
    r = await client.post("/api/network-bans/", json={"asn": 9790}, headers=auth_headers)
    assert r.status_code == 422 and "Head office" in r.json()["detail"]

    # An admin signed in from it recently.
    db_session.add(IpEnrichment(ip_address="118.93.10.5", asn="AS4771", as_name="Spark"))
    session = (await db_session.execute(select(AuthSession).where(AuthSession.user_id == admin_user.id))).scalar_one()
    session.ip_address = "118.93.10.5"
    await db_session.commit()
    r = await client.post("/api/network-bans/", json={"asn": 4771}, headers=auth_headers)
    assert r.status_code == 422 and "signed in" in r.json()["detail"]
    assert "118.93.10.5" not in r.json()["detail"]  # the reason doesn't give their address away

    # The network the request comes from.
    db_session.add(IpEnrichment(ip_address="1.1.1.1", asn="AS13335", as_name="Cloudflare"))
    await db_session.commit()
    async with TestSessionLocal() as db:
        why = await network_ban.why_not_bannable(db, 13335, "1.1.1.1")
    assert why and "connected from" in why

    lookup = (await client.get("/api/network-bans/lookup", params={"q": "AS9790"}, headers=auth_headers)).json()
    assert lookup["name"] == "One NZ" and "Head office" in lookup["not_bannable"] and not lookup["banned"]


@pytest.mark.asyncio
async def test_regular_users_can_look_but_not_ban(client, user_auth_headers):
    assert (await client.get("/api/network-bans/", headers=user_auth_headers)).status_code == 200
    r = await client.post("/api/network-bans/", json={"asn": 15169}, headers=user_auth_headers)
    assert r.status_code == 403
    # The lookup is the ban form's check; its reasons say where people sign in from.
    r = await client.get("/api/network-bans/lookup", params={"q": "AS15169"}, headers=user_auth_headers)
    assert r.status_code == 403
    assert (await client.get("/api/network-bans/")).status_code == 401


@pytest.mark.asyncio
async def test_suggestions_are_networks_with_several_blocked_attackers(client, auth_headers, db_session):
    await _attackers(db_session, GOOGLE_CLOUD, "Google Cloud", ["34.34.226.27", "34.96.39.30", "34.34.254.53"])
    await _attackers(db_session, 14061, "DigitalOcean", ["159.89.1.1", "159.89.1.2"])
    await _attackers(db_session, 16509, "Amazon", ["3.3.3.1", "3.3.3.2", "3.3.3.3"], status="monitored")

    rows = (await client.get("/api/network-bans/suggestions", headers=auth_headers)).json()
    assert [(r["asn"], r["blocked_ips"]) for r in rows] == [(GOOGLE_CLOUD, 3)]

    db_session.add(NetworkBan(asn=GOOGLE_CLOUD))
    await db_session.commit()
    assert (await client.get("/api/network-bans/suggestions", headers=auth_headers)).json() == []


@pytest.mark.asyncio
async def test_the_proxy_gets_the_list(client, db_session):
    db_session.add_all([NetworkBan(asn=GOOGLE_CLOUD), NetworkBan(asn=14061)])
    await db_session.commit()
    r = await client.get("/api/internal/banned-asns", headers=INTERNAL)
    assert r.status_code == 200 and r.json()["asns"] == [14061, GOOGLE_CLOUD] and "db_version" in r.json()
    assert (await client.get("/api/internal/banned-asns")).status_code in (401, 403)


@pytest.mark.asyncio
async def test_cloudflare_rule_carries_the_networks(cloudflare):  # noqa: F811
    connector, fake = cloudflare(
        rules=[
            {"id": "r1", "description": "Ghostwire Block", "action": "block", "expression": "(ip.src eq 20.184.35.52)"}
        ]
    )

    async def sync(asns):  # as network_ban.sync_connector does: send, then record what was sent
        ok, detail = await connector.sync_asns(asns)
        assert ok, detail
        connector.connector.asn_synced = ",".join(str(a) for a in asns)

    await sync([GOOGLE_CLOUD, 14061])
    assert fake.rules[0]["expression"] == (
        "((ip.src eq 20.184.35.52)) or (ip.src in $ghostwire_block) or (ip.src.asnum in {14061 396982})"
    )
    await sync([14061])
    assert fake.rules[0]["expression"].endswith("$ghostwire_block) or (ip.src.asnum in {14061})")
    await sync([])
    assert fake.rules[0]["expression"] == "((ip.src eq 20.184.35.52)) or (ip.src in $ghostwire_block)"

    # An IP sync leaves the networks alone.
    await sync([15169])
    connector._rules_checked = False
    await connector.add_to_blocklist("203.0.113.9")
    assert fake.rules[0]["expression"].endswith("$ghostwire_block) or (ip.src.asnum in {15169})")


@pytest.mark.asyncio
async def test_an_adopted_rules_own_network_conditions_are_kept(cloudflare):  # noqa: F811
    mine = "(ip.geoip.country eq \"CN\") or (ip.src.asnum in {14061 16509})"
    connector, fake = cloudflare(
        rules=[{"id": "r1", "description": "Ghostwire Block", "action": "block", "expression": mine}]
    )
    await connector.add_to_blocklist("203.0.113.9")
    ok, _ = await connector.sync_asns([])  # nothing banned: nothing of theirs is removed
    assert ok and fake.rules[0]["expression"] == f"({mine}) or (ip.src in $ghostwire_block)"
    connector.connector.asn_synced = ""
    ok, _ = await connector.sync_asns([GOOGLE_CLOUD])
    connector.connector.asn_synced = str(GOOGLE_CLOUD)
    assert (
        fake.rules[0]["expression"]
        == f"({mine}) or (ip.src in $ghostwire_block) or (ip.src.asnum in {{{GOOGLE_CLOUD}}})"
    )
    ok, _ = await connector.sync_asns([])
    assert fake.rules[0]["expression"] == f"({mine}) or (ip.src in $ghostwire_block)"


@pytest.mark.asyncio
async def test_a_failed_or_raced_sync_never_leaves_two_clauses(cloudflare):  # noqa: F811
    connector, fake = cloudflare(
        rules=[{"id": "r1", "description": "Ghostwire Block", "action": "block", "expression": "(ip.src eq 1.2.3.4)"}]
    )
    connector.connector.asn_synced = "1"  # what the DB says, though Cloudflare got more since
    for _ in range(3):  # a sync that keeps failing on another zone is retried every pass
        await connector.sync_asns([1, 2])
    expression = fake.rules[0]["expression"]
    assert expression.endswith("$ghostwire_block) or (ip.src.asnum in {1 2})") and expression.count("asnum") == 1

    # An IP push (or "Ensure rule") with a stale asn_synced leaves the clause as it is ...
    connector._rules_checked = False
    await connector.add_to_blocklist("203.0.113.9")
    assert fake.rules[0]["expression"] == expression
    # ... and unbanning AS2 really removes it.
    await connector.sync_asns([1])
    assert fake.rules[0]["expression"].endswith("$ghostwire_block) or (ip.src.asnum in {1})")
    assert fake.rules[0]["expression"].count("asnum") == 1


@pytest.mark.asyncio
async def test_a_rule_created_between_syncs_gets_the_networks(cloudflare):  # noqa: F811
    connector, fake = cloudflare(rules=[])
    connector.connector.asn_synced = f"14061,{GOOGLE_CLOUD}"  # sent before; this zone's rule is new
    await connector.add_to_blocklist("203.0.113.9")
    assert fake.rules[-1]["expression"] == "(ip.src in $ghostwire_block) or (ip.src.asnum in {14061 396982})"


@pytest.mark.asyncio
async def test_push_task_only_calls_cloudflare_when_the_list_changes(db_session, monkeypatch):
    calls = []

    class Fake:
        async def sync_asns(self, asns):
            calls.append(asns)
            return True, "ok"

    monkeypatch.setattr("app.services.firewall_service.get_connector", lambda c: Fake())
    db_session.add_all(
        [
            FirewallConnector(name="CF", connector_type="cloudflare", host="api.cloudflare.com"),
            FirewallConnector(name="GW", connector_type="unifi", host="192.168.0.1"),
            NetworkBan(asn=GOOGLE_CLOUD),
        ]
    )
    await db_session.commit()

    async with TestSessionLocal() as db:
        # Nothing banned and nothing ever sent: Cloudflare isn't called at all (an upgrade with
        # no bans must not create lists and rules, or fail every pass on a full Free plan).
        ban = (await db.execute(select(NetworkBan))).scalar_one()
        await db.delete(ban)
        await db.commit()
        assert await network_ban.sync_cloudflare(db) == {"synced": 0, "failed": 0} and calls == []
        db.add(NetworkBan(asn=GOOGLE_CLOUD))
        await db.commit()
        assert await network_ban.sync_cloudflare(db) == {"synced": 1, "failed": 0}
        assert await network_ban.sync_cloudflare(db) == {"synced": 0, "failed": 0}
        db.add(NetworkBan(asn=14061))
        await db.commit()
        await network_ban.sync_cloudflare(db)
    assert calls == [[GOOGLE_CLOUD], [14061, GOOGLE_CLOUD]]


@pytest.mark.asyncio
async def test_cloudflare_failure_is_retried_next_pass(db_session, monkeypatch):
    results = iter([(False, "403 Forbidden"), (True, "ok")])

    class Fake:
        async def sync_asns(self, asns):
            return next(results)

    monkeypatch.setattr("app.services.firewall_service.get_connector", lambda c: Fake())
    db_session.add_all(
        [FirewallConnector(name="CF", connector_type="cloudflare", host="x"), NetworkBan(asn=GOOGLE_CLOUD)]
    )
    await db_session.commit()
    async with TestSessionLocal() as db:
        assert await network_ban.sync_cloudflare(db) == {"synced": 0, "failed": 1}
        assert await network_ban.sync_cloudflare(db) == {"synced": 1, "failed": 0}
        since = datetime.now(UTC) - timedelta(minutes=1)
        cf = (await db.execute(select(FirewallConnector).where(FirewallConnector.name == "CF"))).scalar_one()
        assert cf.asn_synced == str(GOOGLE_CLOUD) and cf.last_sync_at >= since


@pytest.mark.asyncio
async def test_bans_stop_at_what_a_cloudflare_rule_holds(client, auth_headers, db_session, monkeypatch):
    monkeypatch.setattr(network_ban, "MAX_BANNED_NETWORKS", 1)
    db_session.add(NetworkBan(asn=14061))
    await db_session.commit()
    r = await client.post("/api/network-bans/", json={"asn": GOOGLE_CLOUD}, headers=auth_headers)
    assert r.status_code == 422 and "unban one first" in r.json()["detail"]


@pytest.mark.asyncio
async def test_the_sync_button_always_sends_and_records_it(db_session, monkeypatch):
    calls = []

    class Fake:
        async def sync_asns(self, asns):
            calls.append(asns)
            return True, "ok"

    monkeypatch.setattr("app.services.firewall_service.get_connector", lambda c: Fake())
    cf = FirewallConnector(name="CF", connector_type="cloudflare", host="x", asn_synced=str(GOOGLE_CLOUD))
    db_session.add_all([cf, NetworkBan(asn=GOOGLE_CLOUD)])
    await db_session.commit()
    async with TestSessionLocal() as db:
        assert await network_ban.sync_connector(db, cf.id) == (None, "up to date", 1)
        assert await network_ban.sync_connector(db, cf.id, force=True) == (True, "ok", 1)
    assert calls == [[GOOGLE_CLOUD]]
