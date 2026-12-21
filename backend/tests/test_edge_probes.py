"""Scanner probe paths blocked at Cloudflare, and those blocks read back as threat events.

The "Ghostwire Block" rule of a Cloudflare firewall also blocks paths no site serves (.env
files, .git folders, dumps): app.core.probe_paths. Cloudflare's blocks of them are imported
as ``edge_probe`` threat events (app.services.edge_blocks), so the scanners get banned.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from app.core import probe_paths as pp
from app.models.firewall import FirewallConnector
from app.models.setting import Setting
from app.models.waf import ThreatActor, ThreatEvent, ThreatThreshold
from app.services import edge_blocks
from app.services.firewall_service import CloudflareConnector
from sqlalchemy import select

from tests.test_cloudflare_firewall import cloudflare  # noqa: F401  (fixture)

P = "lower(http.request.uri.path)"
BUILTIN = pp.probe_paths().cloudflare_clause()


def probes_on(connector, extra=None):
    connector.connector.probe_block = True
    connector.connector.probe_paths = extra
    connector._rules_checked = False


# --- the path list -------------------------------------------------------------------------


def test_builtin_list_catches_nested_and_variant_secrets():
    paths = pp.probe_paths()
    for probe in ("/.env", "/backend/.env", "/api/.env.production", "/.ENV.local", "/app/.git/config", "/DB.SQL"):
        assert paths.matches(probe), probe
    for page in ("/", "/env", "/.github/workflows", "/environment", "/assets/app.js", "/.well-known/acme-challenge/x"):
        assert not paths.matches(page), page
    assert paths.matches("/.env?x=1")  # the query string is not part of the path


@pytest.mark.parametrize(
    ("raw", "normal"),
    [
        ("//xmlrpc.php", "/xmlrpc.php"),
        ("/%2eenv", "/.env"),
        ("/a/../.env", "/.env"),
        ("/./.env", "/.env"),
        ("/a\\.git\\config", "/a/.git/config"),
        ("/A%2Fb", "/a%2fb"),  # an escaped slash stays escaped
        ("/foo//bar/?x=1", "/foo/bar/"),
        ("/..", "/"),
    ],
)
def test_paths_are_matched_as_cloudflare_normalises_them(raw, normal):
    # Cloudflare's rule sees the normalised path, but its events report the raw one: a block of
    # //xmlrpc.php was skipped as "not a probe" on the live install.
    assert pp.normalise(raw) == normal


def test_blocks_of_disguised_probes_still_count():
    paths = pp.probe_paths("/xmlrpc.php")
    assert paths.matches("//xmlrpc.php") and paths.matches("/%2Eenv") and paths.matches("/x/..//.git/HEAD")
    assert not paths.matches("/index.html")


def test_extra_paths_syntax():
    assert pp.validate_extra("/wp-admin/\n*/.bak\n# a comment\n\n/XMLRPC.php") == "*/.bak\n/wp-admin/\n/xmlrpc.php"
    extra = pp.probe_paths("/wp-admin/\n/xmlrpc.php\n*/.bak")
    assert extra.matches("/wp-admin/install.php") and extra.matches("/xmlrpc.php") and extra.matches("/a/.bak")
    assert not extra.matches("/xmlrpc.php/x") and not extra.matches("/wp-admin")
    assert pp.validate_extra("") is None and pp.validate_extra(None) is None


@pytest.mark.parametrize(
    "bad",
    ["wp-admin", "/", '/a"b', "/a b", "/a{b}", "/a\\b", "/a?x", "/a*b", "/" + "x" * 250],
)
def test_extra_paths_cloudflare_cant_take_are_refused(bad):
    with pytest.raises(ValueError, match=r"starts with|block every page|can't be used|longer than"):
        pp.validate_extra(bad)


def test_extra_paths_already_covered_add_nothing_to_the_rule():
    assert pp.probe_paths("/.env\n/api/.env\n/.git/config").cloudflare_clause() == BUILTIN


def test_too_many_or_too_long_extra_paths_are_refused():
    with pytest.raises(ValueError, match="At most"):
        pp.validate_extra("\n".join(f"/p{n}" for n in range(pp.MAX_EXTRA_PATHS + 1)))
    with pytest.raises(ValueError, match="Too many"):
        pp.validate_extra("\n".join(f"/{'x' * 150}{n}" for n in range(30)))


# --- the rule --------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_new_rule_blocks_the_probe_paths(cloudflare):  # noqa: F811
    connector, fake = cloudflare(rules=[], entrypoint=False)
    probes_on(connector)
    assert (await connector.ensure_firewall_rule())["success"]
    assert fake.rules[0]["expression"] == f"(ip.src in $ghostwire_block) or {BUILTIN}"
    assert f'{P} contains "/.env"' in BUILTIN and f'{P} contains "/.git/"' in BUILTIN


@pytest.mark.asyncio
async def test_an_adopted_rule_keeps_its_own_conditions_and_paths(cloudflare):  # noqa: F811
    theirs = f'(ip.src eq 20.184.35.52) or (starts_with({P}, "/wp-admin/"))'
    connector, fake = cloudflare(
        rules=[{"id": "r1", "description": "Ghostwire Block", "action": "block", "expression": theirs}]
    )
    probes_on(connector)
    await connector.ensure_firewall_rule()
    assert fake.rules[0]["expression"] == f"({theirs}) or (ip.src in $ghostwire_block) or {BUILTIN}"

    # Probes off: Ghostwire's clause goes, theirs (before the list check) stays.
    connector.connector.probe_block = False
    await connector.ensure_firewall_rule()
    assert fake.rules[0]["expression"] == f"({theirs}) or (ip.src in $ghostwire_block)"


@pytest.mark.asyncio
async def test_changing_the_paths_replaces_the_clause(cloudflare):  # noqa: F811
    connector, fake = cloudflare(rules=[], entrypoint=False)
    probes_on(connector)
    await connector.ensure_firewall_rule()
    probes_on(connector, "/wp-admin/\n/xmlrpc.php")
    await connector.ensure_firewall_rule()
    expression = fake.rules[0]["expression"]
    assert expression.count('contains "/.env"') == 1
    assert f'starts_with({P}, "/wp-admin/")' in expression and '"/xmlrpc.php"' in expression

    # And unchanged settings don't touch the rule again.
    patches = sum(1 for m, _ in fake.calls if m == "PATCH")
    await connector.ensure_firewall_rule()
    assert sum(1 for m, _ in fake.calls if m == "PATCH") == patches


@pytest.mark.asyncio
async def test_networks_and_probe_paths_live_side_by_side(cloudflare):  # noqa: F811
    connector, fake = cloudflare(rules=[], entrypoint=False)
    probes_on(connector)
    ok, _ = await connector.sync_asns([14061])
    assert ok
    connector.connector.asn_synced = "14061"
    assert fake.rules[0]["expression"] == f"(ip.src in $ghostwire_block) or (ip.src.asnum in {{14061}}) or {BUILTIN}"

    # An IP push keeps both; a network sync changes only the networks.
    await connector.add_to_blocklist("203.0.113.9")
    assert fake.rules[0]["expression"].count("asnum") == 1 and fake.rules[0]["expression"].endswith(BUILTIN)
    await connector.sync_asns([])
    assert fake.rules[0]["expression"] == f"(ip.src in $ghostwire_block) or {BUILTIN}"


# --- reading Cloudflare's blocks --------------------------------------------------------------


def _event(ip, path, ray, host="app.example.com", query=""):
    return {
        "datetime": "2026-12-21T07:00:00Z",
        "clientIP": ip,
        "clientRequestHTTPHost": host,
        "clientRequestHTTPMethodName": "GET",
        "clientRequestPath": path,
        "clientRequestQuery": query,
        "userAgent": "Mozilla/5.0",
        "rayName": ray,
        "clientCountryName": "DE",
    }


@pytest.mark.asyncio
async def test_edge_blocks_reads_the_rules_events(cloudflare):  # noqa: F811
    connector, fake = cloudflare(
        rules=[{"id": "r9", "description": "Ghostwire Block", "action": "block", "expression": "(ip.src in $x)"}]
    )
    fake.events = [_event("34.65.66.225", "/backend/.env", "a1"), _event("34.65.66.225", "/backend/.env", "a1")]
    until = datetime(2026, 12, 21, 8, 0, tzinfo=UTC)
    events = await connector.edge_blocks(until - timedelta(minutes=15), until)
    assert [(e["rayName"], e["zone"]) for e in events] == [("a1", "example.com")]  # a repeated ray once
    query = fake.graphql[0]["filter"]
    assert query == {
        "datetime_geq": "2026-12-21T07:45:00Z",
        "datetime_lt": "2026-12-21T08:00:00Z",
        "action": "block",
        "ruleId": "r9",
    }


@pytest.mark.asyncio
async def test_the_test_says_when_the_token_cant_read_analytics(cloudflare):  # noqa: F811
    connector, fake = cloudflare(rules=[], entrypoint=False)
    probes_on(connector)
    connector.connector.learn_edge_blocks = True
    fake.analytics_denied = True
    result = await connector.test_connection()
    findings = {f["item"]: f for f in result["findings"]}
    assert findings["Scanner probe paths"]["status"] == "missing"  # no rule yet
    learn = findings["Banning what Cloudflare blocks"]
    assert learn["status"] == "missing" and "Analytics" in learn["detail"]

    await connector.ensure_firewall_rule()
    with pytest.raises(RuntimeError, match="permission"):  # the import fails, and is retried later
        await connector.edge_blocks(datetime.now(UTC) - timedelta(minutes=5), datetime.now(UTC))
    fake.analytics_denied = False
    findings = {f["item"]: f for f in (await connector.test_connection())["findings"]}
    assert findings["Scanner probe paths"]["status"] == "ok"
    assert findings["Banning what Cloudflare blocks"]["status"] == "ok"


@pytest.mark.asyncio
async def test_blocked_probes_become_threat_events_and_bans(db_session, monkeypatch):
    connector = FirewallConnector(name="CF", connector_type="cloudflare", host="api.cloudflare.com")
    db_session.add_all(
        [
            connector,
            ThreatThreshold(name="Firewall ban", threat_score=150, response_action="firewall_ban", priority=4),
            ThreatActor(ip_address="34.32.68.179", current_status="firewall_banned", threat_score=500),
            Setting(key="trusted_ips", value=json.dumps(["45.79.0.0/16"])),
        ]
    )
    await db_session.commit()

    scanner = "34.65.66.225"
    events = [_event(scanner, f"/p{n}/.env", f"s{n}", query="?a=1") for n in range(8)]
    events += [
        _event("34.64.58.192", "/index.html", "l1"),  # blocked for its IP, not a probe
        _event("10.0.0.5", "/.env", "p1"),  # private
        _event("45.79.1.9", "/.env", "t1"),  # trusted
        _event("203.0.113.7", "/.env", "d1"),  # documentation range: never bannable
        _event("34.32.68.179", "/.git/config", "b1"),  # already firewall-banned
    ]
    seen = {}

    async def fake_blocks(self, since, until):
        seen["window"] = (since, until)
        return events

    monkeypatch.setattr(CloudflareConnector, "edge_blocks", fake_blocks)
    result = await edge_blocks.import_connector(db_session, connector)
    assert result == {"read": len(events), "recorded": edge_blocks.MAX_EVENTS_PER_IP, "ips": 1}

    rows = (await db_session.execute(select(ThreatEvent).order_by(ThreatEvent.request_uri))).scalars().all()
    assert {r.client_ip for r in rows} == {scanner}
    assert len(rows) == edge_blocks.MAX_EVENTS_PER_IP  # capped per IP per read
    assert rows[0].category == "edge_probe" and rows[0].severity == "high"
    assert rows[0].request_uri == "/p0/.env?a=1" and rows[0].host == "app.example.com"
    assert "ray s0" in rows[0].matched_payload
    actor = (await db_session.execute(select(ThreatActor).where(ThreatActor.ip_address == scanner))).scalar_one()
    assert actor.current_status == "firewall_banned"  # 5 x 50 points passes the 150 threshold

    # The window: 15 minutes the first time, then from where the last read stopped.
    since, until = seen["window"]
    assert timedelta(minutes=14) < until - since <= timedelta(minutes=15)
    assert connector.edge_events_since == until
    events.clear()
    await edge_blocks.import_connector(db_session, connector)
    assert seen["window"][0] == until


@pytest.mark.asyncio
async def test_import_all_skips_firewalls_that_dont_learn_and_survives_failures(db_session, monkeypatch):
    learning = FirewallConnector(name="CF", connector_type="cloudflare", host="x")
    quiet = FirewallConnector(name="CF2", connector_type="cloudflare", host="x", learn_edge_blocks=False)
    db_session.add_all([learning, quiet])
    await db_session.commit()
    calls = []

    async def denied(self, since, until):
        calls.append(self.connector.name)
        raise RuntimeError("Cloudflare analytics: does not have permission")

    monkeypatch.setattr(CloudflareConnector, "edge_blocks", denied)
    assert await edge_blocks.import_all(db_session) == {"recorded": 0, "ips": 0, "failed": 1}
    assert calls == ["CF"]
    await db_session.refresh(learning)
    assert learning.edge_events_since is None  # not moved on: read again next pass


# --- the API ---------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_api_saves_probe_settings_and_applies_the_rule(client, auth_headers, monkeypatch):
    applied = []

    async def ensure(self):
        applied.append((self.connector.probe_block, self.connector.probe_paths))
        return {"success": True, "results": [{"item": "example.com", "status": "ok", "detail": "Updated rule"}]}

    monkeypatch.setattr(CloudflareConnector, "ensure_firewall_rule", ensure)

    r = await client.get("/api/firewalls/probe-paths", headers=auth_headers)
    assert r.status_code == 200 and "/.env" in r.json()["contains"]

    bad = {"name": "CF", "connector_type": "cloudflare", "host": "api.cloudflare.com", "probe_paths": "wp-admin"}
    r = await client.post("/api/firewalls", json=bad, headers=auth_headers)
    assert r.status_code == 422 and "Probe paths" in r.text

    r = await client.post(
        "/api/firewalls", json={**bad, "probe_paths": "/WP-admin/\n/xmlrpc.php"}, headers=auth_headers
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["probe_block"] and body["learn_edge_blocks"] and body["probe_paths"] == "/wp-admin/\n/xmlrpc.php"
    assert body["rule_result"] == {"success": True, "message": "example.com: Updated rule"}
    assert applied == [(True, "/wp-admin/\n/xmlrpc.php")]  # a new firewall blocks probes at once

    # A rename doesn't touch Cloudflare; turning the probes off does.
    r = await client.put(f"/api/firewalls/{body['id']}", json={"name": "Edge"}, headers=auth_headers)
    assert r.json()["rule_result"] is None and len(applied) == 1
    r = await client.put(f"/api/firewalls/{body['id']}", json={"probe_block": False}, headers=auth_headers)
    assert r.json()["rule_result"]["success"] and applied[-1] == (False, "/wp-admin/\n/xmlrpc.php")

    # Router firewalls take the fields but never call Cloudflare.
    r = await client.post(
        "/api/firewalls",
        json={"name": "GW", "connector_type": "unifi", "host": "192.168.0.1", "probe_block": True},
        headers=auth_headers,
    )
    assert r.status_code == 201 and r.json()["rule_result"] is None and len(applied) == 2
