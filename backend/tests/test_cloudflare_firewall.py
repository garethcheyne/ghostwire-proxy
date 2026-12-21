"""Cloudflare firewall: bans go into an account IP list that a "Ghostwire Block" WAF rule blocks."""

import json
from unittest.mock import MagicMock

import httpx
import pytest
from app.models.firewall import FirewallConnector
from app.services import firewall_service
from app.services.firewall_service import CloudflareConnector, get_connector


class FakeCloudflare:
    """Just enough of the Cloudflare API: one zone, account IP lists and custom rules."""

    def __init__(self, rules=None, entrypoint=True):
        self.lists: dict[str, dict] = {}
        self.items: dict[str, list[dict]] = {}
        self.rules = rules if rules is not None else []
        self.entrypoint = entrypoint
        self.calls: list[tuple[str, str]] = []
        self.events: list[dict] = []  # firewall events the GraphQL API returns
        self.graphql: list[dict] = []  # the variables of each GraphQL query
        self.analytics_denied = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path, method = request.url.path.removeprefix("/client/v4"), request.method
        self.calls.append((method, path))
        body = json.loads(request.content) if request.content else None

        def ok(result, **extra):
            return httpx.Response(200, json={"success": True, "result": result, **extra})

        if path == "/zones":
            return ok([{"id": "z1", "name": "example.com", "account": {"id": "acc"}}])
        if path == "/accounts/acc/rules/lists":
            if method == "POST":
                lst = {"id": f"l{len(self.lists) + 1}", "name": body["name"], "kind": body["kind"]}
                self.lists[lst["id"]] = lst
                self.items[lst["id"]] = []
                return ok(lst)
            return ok(list(self.lists.values()))
        if path.startswith("/accounts/acc/rules/lists/bulk_operations/"):
            return ok({"status": "completed"})
        if path.startswith("/accounts/acc/rules/lists/") and path.endswith("/items"):
            items = self.items[path.split("/")[5]]
            if method == "POST":
                items += [{"id": f"i{len(items) + n}", "ip": b["ip"]} for n, b in enumerate(body)]
                return ok({"operation_id": "op"})
            if method == "DELETE":
                gone = {i["id"] for i in body["items"]}
                items[:] = [i for i in items if i["id"] not in gone]
                return ok({"operation_id": "op"})
            search = request.url.params.get("search")
            return ok([i for i in items if not search or search in i["ip"]], result_info={"cursors": {}})
        entry = "/zones/z1/rulesets/phases/http_request_firewall_custom/entrypoint"
        if path == entry:
            if method == "PUT":
                self.entrypoint = True
                self.rules = [dict(r, id=f"r{n}") for n, r in enumerate(body["rules"])]
                return ok({"id": "rs", "rules": self.rules})
            if not self.entrypoint:
                return httpx.Response(404, json={"success": False, "errors": [{"code": 10003, "message": "not found"}]})
            return ok({"id": "rs", "rules": self.rules})
        if path == "/graphql":
            if self.analytics_denied:
                return httpx.Response(
                    200, json={"data": None, "errors": [{"message": "does not have permission 'zone.analytics.read'"}]}
                )
            self.graphql.append(body["variables"])
            limit = body["variables"]["limit"]
            return httpx.Response(
                200, json={"data": {"viewer": {"zones": [{"firewallEventsAdaptive": self.events[:limit]}]}}}
            )
        if path == "/zones/z1/rulesets/rs/rules" and method == "POST":
            self.rules.append(dict(body, id=f"r{len(self.rules)}"))
            return ok({"id": "rs", "rules": self.rules})
        if path.startswith("/zones/z1/rulesets/rs/rules/") and method == "PATCH":
            rule = next(r for r in self.rules if r["id"] == path.rsplit("/", 1)[1])
            rule.update(body)
            return ok({"id": "rs", "rules": self.rules})
        return httpx.Response(404, json={"success": False, "errors": [{"code": 0, "message": f"{method} {path}"}]})


@pytest.fixture
def cloudflare(monkeypatch):
    def make(**kw):
        fake = FakeCloudflare(**kw)
        model = MagicMock(spec=FirewallConnector)
        model.connector_type = "cloudflare"
        model.host = "api.cloudflare.com"
        model.port = model.username = model.api_key = model.site_id = None
        model.address_list_name = "ghostwire_block"
        model.asn_synced = None  # no banned networks sent yet
        # Probe paths off, so these tests see the list and network clauses alone
        # (test_edge_probes covers the probe clause).
        model.probe_block = False
        model.probe_paths = None
        model.learn_edge_blocks = False
        connector = get_connector(model)

        async def client():
            return httpx.AsyncClient(transport=httpx.MockTransport(fake), base_url=firewall_service.CLOUDFLARE_API)

        monkeypatch.setattr(connector, "_client", client)
        return connector, fake

    return make


def ips(fake):
    return sorted(i["ip"] for items in fake.items.values() for i in items)


@pytest.mark.asyncio
async def test_adopts_the_named_rule_keeping_what_it_already_blocked(cloudflare):
    rules = [
        {"id": "r0", "description": "Allow API", "action": "skip", "expression": "(http.host eq \"a\")"},
        {"id": "r1", "description": "Ghostwire Block", "action": "block", "expression": "(ip.src eq 20.184.35.52)"},
    ]
    connector, fake = cloudflare(rules=rules)
    assert isinstance(connector, CloudflareConnector)

    assert await connector.add_to_blocklist("34.96.39.30") == (True, "34.96.39.30 on Cloudflare list 'ghostwire_block'")
    assert [lst["name"] for lst in fake.lists.values()] == ["ghostwire_block"]
    assert ips(fake) == ["34.96.39.30"]
    assert fake.rules[1]["expression"] == "((ip.src eq 20.184.35.52)) or (ip.src in $ghostwire_block)"
    assert fake.rules[1]["action"] == "block"
    assert fake.rules[0]["expression"] == "(http.host eq \"a\")"  # other rules untouched
    assert len(fake.rules) == 2  # no new rule on a plan with no room

    # Again: already listed, and the rule already blocks the list.
    patches = sum(1 for m, _ in fake.calls if m == "PATCH")
    assert (await connector.add_to_blocklist("34.96.39.30"))[0]
    assert ips(fake) == ["34.96.39.30"]
    assert sum(1 for m, _ in fake.calls if m == "PATCH") == patches


@pytest.mark.asyncio
async def test_creates_the_rule_when_missing(cloudflare):
    connector, fake = cloudflare(rules=[], entrypoint=False)
    assert (await connector.add_to_blocklist("34.96.39.30"))[0]
    assert [(r["description"], r["expression"]) for r in fake.rules] == [
        ("Ghostwire Block", "(ip.src in $ghostwire_block)")
    ]

    connector, fake = cloudflare(rules=[{"id": "r0", "description": "Other", "action": "skip", "expression": "x"}])
    assert (await connector.add_to_blocklist("34.96.39.30"))[0]
    assert [r["description"] for r in fake.rules] == ["Other", "Ghostwire Block"]


@pytest.mark.asyncio
async def test_ipv6_is_banned_as_its_64_and_removed_again(cloudflare):
    connector, fake = cloudflare(rules=[])
    batch = await connector.add_many_to_blocklist(["2a01:239:37d:f700::1", "34.96.39.30", "34.96.39.30"])
    assert all(ok for ok, _ in batch.values())
    assert ips(fake) == ["2a01:239:37d:f700::/64", "34.96.39.30"]
    posts = [p for m, p in fake.calls if m == "POST" and p.endswith("/items")]
    assert len(posts) == 1  # one list operation for the whole batch

    assert await connector.remove_from_blocklist("2a01:239:37d:f700::1")
    assert ips(fake) == ["34.96.39.30"]
    assert await connector.get_blocklist() == ["34.96.39.30"]


@pytest.mark.asyncio
async def test_list_name_is_made_cloudflare_safe(cloudflare):
    connector, _ = cloudflare()
    connector.connector.address_list_name = "Ghostwire Block!"
    assert connector._list_name() == "ghostwire_block"


@pytest.mark.asyncio
async def test_failure_is_reported_not_raised(cloudflare):
    connector, _ = cloudflare()

    def denied(request):
        return httpx.Response(
            403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}
        )

    async def client():
        return httpx.AsyncClient(transport=httpx.MockTransport(denied), base_url=firewall_service.CLOUDFLARE_API)

    connector._client = client
    ok, msg = await connector.add_to_blocklist("34.96.39.30")
    assert not ok and "Authentication error" in msg
    result = await connector.test_connection()
    assert not result["success"] and "Authentication error" in result["error"]
