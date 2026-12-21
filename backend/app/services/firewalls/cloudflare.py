"""Cloudflare WAF: bans go into an account IP list that a custom rule blocks; banned networks
(ASNs) and scanner probe paths go into the same rule's expression, and Cloudflare's blocks
of those paths are read back (edge_blocks) so the scanners are banned too."""

import asyncio
import ipaddress
import logging
import re
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select

from app.core.probe_paths import probe_paths
from app.core.security import decrypt_data
from app.models.firewall import FirewallConnector
from app.services.firewalls.base import BaseFirewallConnector

logger = logging.getLogger(__name__)


CLOUDFLARE_API = "https://api.cloudflare.com/client/v4"


class CloudflareConnector(BaseFirewallConnector):
    """Cloudflare: bans go into an account IP list that one WAF custom rule per zone blocks.

    Cloudflare sees a proxied site's visitors before they reach this server, so a ban
    here stops them at the edge; the router only sees Cloudflare's addresses for them.

    The list is ``address_list_name`` made Cloudflare-safe (default ``ghostwire_block``).
    In every zone the token can see, the custom rule described as RULE_NAME blocks
    ``ip.src in $<list>``. The Free plan allows five custom rules, often all used, so an
    existing rule with that description is adopted: the list check is added to its
    expression with "or", keeping whatever else it already blocked.

    Lists take IPv6 only as /64 or wider, so an IPv6 address is banned as its /64.

    With ``probe_block`` on (the default) the rule also blocks scanner probe paths
    (app.core.probe_paths: .env files, .git folders, dumps ...) for every site in the zone,
    so they never reach this server. Ghostwire's clauses follow the list check:
    ``(ip.src in $list) or (ip.src.asnum in {...}) or (<probe paths>)``.

    The token is the connector's API key or, when that is empty, the enabled Cloudflare
    DNS provider's. It needs Zone WAF Edit and Account Filter Lists Edit (the API calls
    them "Zone WAF Write" and "Account Rule Lists Write") besides Zone Read, and Zone
    Analytics Read to read the blocks back (``learn_edge_blocks``).
    """

    RULE_NAME = "Ghostwire Block"

    def __init__(self, connector: FirewallConnector):
        super().__init__(connector)
        self._account_id: str | None = None
        self._list_id: str | None = None
        self._rules_checked = False

    def _list_name(self) -> str:
        name = re.sub(r"[^a-z0-9_]+", "_", (self.connector.address_list_name or "ghostwire_block").lower())
        return name.strip("_")[:50] or "ghostwire_block"

    @staticmethod
    def _list_item(ip: str) -> str:
        addr = ipaddress.ip_address(ip.strip())
        if isinstance(addr, ipaddress.IPv6Address):
            return str(ipaddress.ip_network(f"{addr}/64", strict=False))
        return str(addr)

    async def _token(self) -> str | None:
        if self.connector.api_key:
            return decrypt_data(self.connector.api_key)
        from app.core.database import AsyncSessionLocal
        from app.models.dns_provider import DnsProvider

        async with AsyncSessionLocal() as db:
            provider = (
                (
                    await db.execute(
                        select(DnsProvider)
                        .where(DnsProvider.provider_type == "cloudflare", DnsProvider.enabled == True)
                        .order_by(DnsProvider.created_at)
                    )
                )
                .scalars()
                .first()
            )
        if not provider or not provider.api_key:
            return None
        try:
            return decrypt_data(provider.api_key)
        except Exception:
            return provider.api_key

    async def _client(self) -> httpx.AsyncClient:
        token = await self._token()
        if not token:
            raise RuntimeError("No Cloudflare API token: give this firewall one, or add a Cloudflare DNS provider")
        return httpx.AsyncClient(base_url=CLOUDFLARE_API, headers={"Authorization": f"Bearer {token}"}, timeout=20)

    @staticmethod
    def _ok(resp: httpx.Response) -> dict:
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if not data.get("success"):
            err = (data.get("errors") or [{}])[0]
            raise RuntimeError(
                f"Cloudflare: {err.get('message') or f'HTTP {resp.status_code}'} (code {err.get('code')})"
            )
        return data

    async def _zones(self, c: httpx.AsyncClient) -> list[dict]:
        zones = self._ok(await c.get("/zones", params={"per_page": 50}))["result"]
        if not zones:
            raise RuntimeError("Cloudflare: the token can't see any zones (it needs Zone Read)")
        self._account_id = zones[0]["account"]["id"]
        return zones

    async def _get_list_id(self, c: httpx.AsyncClient, create: bool = True) -> str | None:
        if self._list_id:
            return self._list_id
        if not self._account_id:
            await self._zones(c)
        name = self._list_name()
        for lst in self._ok(await c.get(f"/accounts/{self._account_id}/rules/lists"))["result"]:
            if lst["name"] == name:
                self._list_id = lst["id"]
                return self._list_id
        if not create:
            return None
        body = {"name": name, "kind": "ip", "description": "IPs banned by Ghostwire Proxy"}
        self._list_id = self._ok(await c.post(f"/accounts/{self._account_id}/rules/lists", json=body))["result"]["id"]
        logger.info("Cloudflare: created IP list '%s'", name)
        return self._list_id

    async def _wait(self, c: httpx.AsyncClient, result: dict) -> None:
        """List changes run as bulk operations; wait for this one to finish."""
        op = (result or {}).get("operation_id")
        if not op:
            return
        for _ in range(30):
            status = self._ok(await c.get(f"/accounts/{self._account_id}/rules/lists/bulk_operations/{op}"))["result"]
            if status.get("status") == "completed":
                return
            if status.get("status") == "failed":
                raise RuntimeError(f"Cloudflare: list update failed: {status.get('error')}")
            await asyncio.sleep(1)
        raise RuntimeError("Cloudflare: list update still running after 30 s")

    async def _find_items(self, c: httpx.AsyncClient, item: str) -> list[dict]:
        rows = self._ok(
            await c.get(f"/accounts/{self._account_id}/rules/lists/{self._list_id}/items", params={"search": item})
        )["result"]
        return [r for r in rows if r.get("ip") == item]

    def _synced_asns(self) -> list[int] | None:
        """The networks last sent to this firewall (``asn_synced``), or None if never."""
        raw = self.connector.asn_synced
        if raw is None:
            return None
        return [int(a) for a in raw.split(",") if a.strip().isdigit()]

    # A banned-networks clause as Ghostwire writes it: always straight after the list check.
    _OUR_ASN_CLAUSE = re.compile(r"\s+or\s+\(ip\.src\.asnum in \{[\d\s]*\}\)")
    # The probe-paths clause as Ghostwire writes it (ProbePaths.cloudflare_clause): a group of
    # nothing but path tests. Recognised by shape, so a changed list replaces the old one.
    _PATH_TERM = (
        r'(?:lower\(http\.request\.uri\.path\) contains "[^"]*"'
        r'|starts_with\(lower\(http\.request\.uri\.path\), "[^"]*"\)'
        r"|lower\(http\.request\.uri\.path\) in \{[^}]*\})"
    )
    _OUR_PROBE_CLAUSE = re.compile(rf"\s+or\s+\({_PATH_TERM}(?:\s+or\s+{_PATH_TERM})*\)")

    def _probe_block(self) -> bool:
        # None: a connector not saved yet, which the column default turns on.
        return self.connector.probe_block is not False

    def _probe_clause(self) -> str:
        """`` or (<probe paths>)`` for the rule, or "" with probe blocking off."""
        if not self._probe_block():
            return ""
        clause = probe_paths(self.connector.probe_paths).cloudflare_clause()
        return f" or {clause}" if clause else ""

    @staticmethod
    def _asn_clause(asns: list[int]) -> str:
        if not asns:
            return ""
        return f" or (ip.src.asnum in {{{' '.join(str(a) for a in sorted(set(asns)))}}})"

    def _expression(self, current: str | None, asns: list[int] | None) -> str:
        """The rule's expression: ``current`` (whatever else it blocks is kept) with the list
        check, followed by the banned-networks clause for ``asns`` and the probe paths.

        Ghostwire writes its clauses straight after the list check, so every clause of those
        shapes after the check is Ghostwire's and is replaced as a whole: a sync that failed
        part-way, or ran beside another, can't leave a second copy (or an unbanned network)
        behind. Conditions an adopted rule already had sit before the check and are kept.

        ``asns`` None (IP pushes, "Ensure rule") leaves an existing rule's networks alone, since
        only sync_asns, with the connector row locked, knows the current list. A rule being
        created, or adopted, gets the networks last sent (``asn_synced``). The probe paths
        always follow the connector's settings.
        """
        check = f"(ip.src in ${self._list_name()})"
        probes = self._probe_clause()
        if not current:
            return check + self._asn_clause(asns if asns is not None else (self._synced_asns() or [])) + probes
        at = current.rfind(check)
        if at < 0:
            networks = asns if asns is not None else (self._synced_asns() or [])
            return f"({current}) or {check}" + self._asn_clause(networks) + probes
        end = at + len(check)
        tail = current[end:]
        if asns is None:
            found = self._OUR_ASN_CLAUSE.search(tail)
            networks_clause = found.group(0) if found else ""
        else:
            networks_clause = self._asn_clause(asns)
        rest = self._OUR_PROBE_CLAUSE.sub("", self._OUR_ASN_CLAUSE.sub("", tail))
        return current[:end] + networks_clause + probes + rest

    async def _ensure_rules(self, c: httpx.AsyncClient, zones: list[dict], asns: list[int] | None = None) -> list[dict]:
        """Make every zone's RULE_NAME rule block the list (and, given ``asns``, those
        networks); returns a finding per zone."""
        findings = []
        for zone in zones:
            base = f"/zones/{zone['id']}/rulesets"
            resp = await c.get(f"{base}/phases/http_request_firewall_custom/entrypoint")
            rule_body = {
                "description": self.RULE_NAME,
                "action": "block",
                "expression": self._expression(None, asns),
                "enabled": True,
            }
            if resp.status_code == 404:
                self._ok(
                    await c.put(f"{base}/phases/http_request_firewall_custom/entrypoint", json={"rules": [rule_body]})
                )
                findings.append({"item": zone["name"], "status": "ok", "detail": f"Created rule '{self.RULE_NAME}'"})
                continue
            ruleset = self._ok(resp)["result"]
            rule = next((r for r in ruleset.get("rules", []) if r.get("description") == self.RULE_NAME), None)
            if rule is None:
                self._ok(await c.post(f"{base}/{ruleset['id']}/rules", json=rule_body))
                findings.append({"item": zone["name"], "status": "ok", "detail": f"Created rule '{self.RULE_NAME}'"})
                continue
            current = rule.get("expression", "")
            wanted = self._expression(current, asns)
            if wanted != current:
                rule_body["expression"] = wanted
                rule_body["enabled"] = rule.get("enabled", True)
                self._ok(await c.patch(f"{base}/{ruleset['id']}/rules/{rule['id']}", json=rule_body))
                findings.append({"item": zone["name"], "status": "ok", "detail": f"Updated rule '{self.RULE_NAME}'"})
            else:
                state = "ok" if rule.get("enabled", True) else "warning"
                detail = f"Rule '{self.RULE_NAME}' blocks the list" + ("" if state == "ok" else " but is turned off")
                findings.append({"item": zone["name"], "status": state, "detail": detail})
        self._rules_checked = True
        return findings

    async def sync_asns(self, asns: list[int]) -> tuple[bool, str]:
        """Set the banned networks in every zone's rule (network_ban.sync_cloudflare)."""
        try:
            async with await self._client() as c:
                zones = await self._zones(c)
                await self._get_list_id(c)  # the rule names the list, which must exist
                findings = await self._ensure_rules(c, zones, asns)
        except Exception as e:
            return False, str(e)
        return True, "; ".join(f"{f['item']}: {f['detail']}" for f in findings)

    async def _prepare(self, c: httpx.AsyncClient) -> None:
        if not self._rules_checked:
            zones = await self._zones(c)
            await self._get_list_id(c)
            await self._ensure_rules(c, zones)

    async def test_connection(self) -> dict:
        findings: list[dict] = []
        try:
            async with await self._client() as c:
                zones = await self._zones(c)
                findings.append(
                    {"item": "API token", "status": "ok", "detail": f"Zones: {', '.join(z['name'] for z in zones)}"}
                )
                list_id = await self._get_list_id(c, create=False)
                findings.append(
                    {"item": "IP list", "status": "ok", "detail": f"'{self._list_name()}' found"}
                    if list_id
                    else {
                        "item": "IP list",
                        "status": "missing",
                        "detail": f"'{self._list_name()}' not found — will be created on first sync/block",
                    }
                )
                probes = self._probe_clause()
                probes_missing = []
                for zone in zones:
                    resp = await c.get(f"/zones/{zone['id']}/rulesets/phases/http_request_firewall_custom/entrypoint")
                    rules = [] if resp.status_code == 404 else self._ok(resp)["result"].get("rules", [])
                    rule = next((r for r in rules if r.get("description") == self.RULE_NAME), None)
                    if probes and not (rule and probes in rule.get("expression", "")):
                        probes_missing.append(zone["name"])
                    if rule and f"${self._list_name()}" in rule.get("expression", ""):
                        findings.append(
                            {"item": zone["name"], "status": "ok", "detail": f"Rule '{self.RULE_NAME}' found"}
                        )
                    else:
                        findings.append(
                            {
                                "item": zone["name"],
                                "status": "missing",
                                "detail": f"Rule '{self.RULE_NAME}' {'found; the list will be added to it' if rule else 'not found — will be created'} on first sync/block ({len(rules)} custom rules now)",
                            }
                        )
                findings += await self._probe_findings(c, zones, probes, probes_missing)
            return {"success": True, "info": f"Connected to Cloudflare ({len(zones)} zone(s))", "findings": findings}
        except Exception as e:
            return {"success": False, "error": str(e), "findings": findings}

    async def _probe_findings(
        self, c: httpx.AsyncClient, zones: list[dict], probes: str, missing: list[str]
    ) -> list[dict]:
        """Test findings for the probe paths in the rule and for reading Cloudflare's blocks."""
        if not probes:
            return [{"item": "Scanner probe paths", "status": "ok", "detail": "Off: the rule doesn't block them"}]
        paths = probe_paths(self.connector.probe_paths)
        count = len(paths.contains) + len(paths.prefixes) + len(paths.exact)
        findings = [
            {"item": "Scanner probe paths", "status": "ok", "detail": f"The rule blocks {count} probe paths"}
            if not missing
            else {
                "item": "Scanner probe paths",
                "status": "missing",
                "detail": f"Not in the rule yet for {', '.join(missing)}: added when the connector is saved or the next ban is pushed",
            }
        ]
        if self.connector.learn_edge_blocks is False:
            findings.append(
                {
                    "item": "Banning what Cloudflare blocks",
                    "status": "ok",
                    "detail": "Off: probes Cloudflare blocks aren't scored",
                }
            )
            return findings
        try:
            now = datetime.now(UTC)
            await self._query_blocks(c, zones[0]["id"], None, now - timedelta(minutes=5), now, limit=1)
            findings.append(
                {
                    "item": "Banning what Cloudflare blocks",
                    "status": "ok",
                    "detail": "Reads Cloudflare's blocks of probe paths, so those scanners are banned too",
                }
            )
        except Exception as e:
            findings.append(
                {
                    "item": "Banning what Cloudflare blocks",
                    "status": "missing" if "permission" in str(e).lower() else "error",
                    "detail": (
                        "Add Zone → Analytics → Read to the API token: until then, scanners Cloudflare blocks aren't banned"
                        if "permission" in str(e).lower()
                        else str(e)
                    ),
                }
            )
        return findings

    # Cloudflare's firewall events for one custom rule (GraphQL Analytics, Zone Analytics Read).
    _BLOCKS_QUERY = """query($zone: String!, $limit: Int!, $filter: ZoneFirewallEventsAdaptiveFilter_InputObject!) {
  viewer { zones(filter: {zoneTag: $zone}) {
    firewallEventsAdaptive(limit: $limit, filter: $filter, orderBy: [datetime_ASC]) {
      datetime clientIP clientRequestHTTPHost clientRequestHTTPMethodName clientRequestPath clientRequestQuery
      userAgent rayName clientCountryName
    } } } }"""
    # Rows per GraphQL query (Cloudflare's cap is 10,000), and queries per zone per pass.
    BLOCKS_PAGE = 5000
    BLOCKS_PAGES = 4

    @staticmethod
    def _time(value: datetime) -> str:
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    async def _query_blocks(
        self, c: httpx.AsyncClient, zone_id: str, rule_id: str | None, since: datetime, until: datetime, limit: int
    ) -> list[dict]:
        flt: dict = {"datetime_geq": self._time(since), "datetime_lt": self._time(until), "action": "block"}
        if rule_id:
            flt["ruleId"] = rule_id
        variables = {"zone": zone_id, "limit": limit, "filter": flt}
        resp = await c.post("/graphql", json={"query": self._BLOCKS_QUERY, "variables": variables})
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if data.get("errors"):
            raise RuntimeError(f"Cloudflare analytics: {data['errors'][0].get('message', 'error')}")
        if resp.status_code >= 400 or not data.get("data"):
            raise RuntimeError(f"Cloudflare analytics: HTTP {resp.status_code}")
        zones = data["data"]["viewer"]["zones"]
        return zones[0]["firewallEventsAdaptive"] if zones else []

    async def edge_blocks(self, since: datetime, until: datetime) -> list[dict]:
        """Requests the "Ghostwire Block" rule blocked in every zone from ``since`` to ``until``:
        Cloudflare's event fields plus ``zone``. Raises if Cloudflare can't be read."""
        events: list[dict] = []
        async with await self._client() as c:
            for zone in await self._zones(c):
                resp = await c.get(f"/zones/{zone['id']}/rulesets/phases/http_request_firewall_custom/entrypoint")
                if resp.status_code == 404:
                    continue
                rules = self._ok(resp)["result"].get("rules", [])
                rule = next((r for r in rules if r.get("description") == self.RULE_NAME), None)
                if rule is None:
                    continue
                start, seen = since, set()
                for _ in range(self.BLOCKS_PAGES):
                    page = await self._query_blocks(c, zone["id"], rule["id"], start, until, self.BLOCKS_PAGE)
                    for event in page:
                        if event.get("rayName") not in seen:
                            seen.add(event.get("rayName"))
                            events.append({**event, "zone": zone["name"]})
                    if len(page) < self.BLOCKS_PAGE:
                        break
                    # A full page: carry on from its last second (rays already taken are skipped).
                    start = datetime.fromisoformat(page[-1]["datetime"].replace("Z", "+00:00"))
        return events

    async def ensure_firewall_rule(self) -> dict:
        try:
            async with await self._client() as c:
                zones = await self._zones(c)
                await self._get_list_id(c)
                results = await self._ensure_rules(c, zones)
            return {"success": True, "results": results, "message": f"'{self.RULE_NAME}' blocks the list in every zone"}
        except Exception as e:
            logger.error(f"Cloudflare ensure_firewall_rule failed: {e}")
            return {"success": False, "error": str(e)}

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        result = await self.add_many_to_blocklist([ip], comment)
        return result[ip]

    async def add_many_to_blocklist(self, ips: list[str], comment: str = "") -> dict[str, tuple[bool, str]]:
        """Add several IPs in one list operation (a first Sync pushes hundreds)."""
        try:
            async with await self._client() as c:
                await self._prepare(c)
                have: set[str] = set()
                cursor = None
                while True:
                    params = {"per_page": 500, **({"cursor": cursor} if cursor else {})}
                    data = self._ok(
                        await c.get(f"/accounts/{self._account_id}/rules/lists/{self._list_id}/items", params=params)
                    )
                    have.update(r.get("ip") for r in data["result"])
                    cursor = (data.get("result_info") or {}).get("cursors", {}).get("after")
                    if not cursor:
                        break
                items = {ip: self._list_item(ip) for ip in ips}
                new = sorted({item for item in items.values() if item not in have})
                if new:
                    body = [{"ip": item, "comment": (comment or "Ghostwire ban")[:500]} for item in new]
                    result = self._ok(
                        await c.post(f"/accounts/{self._account_id}/rules/lists/{self._list_id}/items", json=body)
                    )["result"]
                    await self._wait(c, result)
            return {ip: (True, f"{item} on Cloudflare list '{self._list_name()}'") for ip, item in items.items()}
        except Exception as e:
            logger.error(f"Cloudflare: adding {len(ips)} IP(s) failed: {e}")
            return {ip: (False, str(e)) for ip in ips}

    async def remove_from_blocklist(self, ip: str) -> bool:
        try:
            async with await self._client() as c:
                await self._zones(c)
                if not await self._get_list_id(c, create=False):
                    return True
                rows = await self._find_items(c, self._list_item(ip))
                if rows:
                    result = self._ok(
                        await c.request(
                            "DELETE",
                            f"/accounts/{self._account_id}/rules/lists/{self._list_id}/items",
                            json={"items": [{"id": r["id"]} for r in rows]},
                        )
                    )["result"]
                    await self._wait(c, result)
            return True
        except Exception as e:
            logger.error(f"Cloudflare: removing {ip} failed: {e}")
            return False

    async def get_blocklist(self) -> list[str]:
        try:
            async with await self._client() as c:
                await self._zones(c)
                if not await self._get_list_id(c, create=False):
                    return []
                ips, cursor = [], None
                while True:
                    params = {"per_page": 500, **({"cursor": cursor} if cursor else {})}
                    data = self._ok(
                        await c.get(f"/accounts/{self._account_id}/rules/lists/{self._list_id}/items", params=params)
                    )
                    ips += [r.get("ip") for r in data["result"]]
                    cursor = (data.get("result_info") or {}).get("cursors", {}).get("after")
                    if not cursor:
                        return ips
        except Exception as e:
            logger.error(f"Cloudflare: reading the list failed: {e}")
            return []
