"""Firewall connector services for RouterOS, UniFi, pfSense, OPNsense and Cloudflare."""

import asyncio
import ipaddress
import logging
import re
from datetime import UTC, datetime

import httpx
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.core.security import decrypt_data
from app.models.firewall import FirewallBlocklist, FirewallConnector

logger = logging.getLogger(__name__)

# Automatic bans reach the firewall as they happen. Code that queues a "pending"
# blocklist entry marks its session with PUSH_REQUESTED; once that session commits,
# the firewall-push task in main.py wakes and pushes it. Waking at commit, not at
# queue time, means the task never looks before the entry is there to find.
PUSH_REQUESTED = "firewall_push_requested"
_push_wanted = asyncio.Event()

# A firewall that refuses this many pushes in a row is left alone until the next
# pass, so an unreachable router (20 s timeout each) doesn't stall a pass for every IP.
MAX_FAILURES_PER_PASS = 3


def request_push() -> None:
    """Wake the firewall-push task now instead of at its next once-a-minute pass."""
    _push_wanted.set()


async def wait_for_push_request(timeout: float) -> bool:
    """Sleep until a push is requested or ``timeout`` seconds pass; True if requested."""
    try:
        await asyncio.wait_for(_push_wanted.wait(), timeout)
        requested = True
    except TimeoutError:
        requested = False
    # Cleared before the pass runs, so a ban committed during the pass wakes the next one.
    _push_wanted.clear()
    return requested


@event.listens_for(Session, "after_commit")
def _push_after_commit(session: Session) -> None:
    if session.info.pop(PUSH_REQUESTED, False):
        request_push()


@event.listens_for(Session, "after_rollback")
def _forget_push_on_rollback(session: Session) -> None:
    session.info.pop(PUSH_REQUESTED, None)


def is_bannable(ip: str) -> bool:
    """Whether ``ip`` may go on a firewall blocklist: only publicly routable addresses.

    LAN clients reaching the proxy through NAT loopback all arrive as the gateway
    (192.168.0.1 here), so the gateway collects threat events from your own scans
    and tools. Pushing it, or any private/loopback address, to the firewall would
    cut the LAN off.
    """
    try:
        return ipaddress.ip_address(ip.strip()).is_global
    except ValueError:
        return False


async def remove_everywhere(db: AsyncSession, ip: str) -> int:
    """Take ``ip`` off every enabled firewall it was pushed to; returns how many it left."""
    rows = (
        await db.execute(
            select(FirewallBlocklist, FirewallConnector)
            .join(FirewallConnector, FirewallConnector.id == FirewallBlocklist.connector_id)
            .where(
                FirewallBlocklist.ip_address == ip,
                FirewallBlocklist.status == "pushed",
                FirewallConnector.enabled == True,
            )
        )
    ).all()
    removed = 0
    for entry, connector in rows:
        try:
            ok = await get_connector(connector).remove_from_blocklist(ip)
        except Exception as e:
            ok = False
            entry.error_message = f"{connector.name}: {e}"[:500]
        if ok:
            entry.status = "removed"
            entry.error_message = None
            removed += 1
        elif not entry.error_message:
            entry.error_message = f"Removing from {connector.name} failed"
    # Pending entries for the IP must not be pushed later.
    for entry in (
        await db.execute(
            select(FirewallBlocklist).where(FirewallBlocklist.ip_address == ip, FirewallBlocklist.status == "pending")
        )
    ).scalars():
        entry.status = "removed"
    return removed


class BaseFirewallConnector:
    """Base class for firewall connectors."""

    def __init__(self, connector: FirewallConnector):
        self.connector = connector
        self.host = connector.host
        self.port = connector.port
        self.username = connector.username

    async def test_connection(self) -> dict:
        raise NotImplementedError

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        raise NotImplementedError

    async def remove_from_blocklist(self, ip: str) -> bool:
        raise NotImplementedError

    async def sync_asns(self, asns: list[int]) -> tuple[bool, str]:
        """Set the banned networks (ASNs). Only firewalls that can match on ASN have it."""
        return False, f"{self.connector.connector_type} firewalls can't ban networks"

    async def get_blocklist(self) -> list[str]:
        raise NotImplementedError


class RouterOSConnector(BaseFirewallConnector):
    """MikroTik RouterOS REST API connector."""

    def _get_base_url(self) -> str:
        port = self.port or 443
        return f"https://{self.host}:{port}/rest"

    def _get_auth(self) -> tuple[str, str]:
        password = decrypt_data(self.connector.password) if self.connector.password else ""
        return (self.username or "admin", password)

    async def test_connection(self) -> dict:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.get(
                    f"{self._get_base_url()}/system/identity",
                    auth=self._get_auth(),
                )
                if resp.status_code == 200:
                    data = resp.json()
                    return {"success": True, "identity": data.get("name", "unknown")}
                return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        list_name = self.connector.address_list_name or "ghostwire-blocked"
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.put(
                    f"{self._get_base_url()}/ip/firewall/address-list",
                    auth=self._get_auth(),
                    json={
                        "list": list_name,
                        "address": ip,
                        "comment": comment or "Blocked by Ghostwire Proxy",
                    },
                )
                raw_response = f"HTTP {resp.status_code}: {resp.text[:500]}"
                if resp.status_code in (200, 201):
                    return True, raw_response
                return False, raw_response
        except Exception as e:
            logger.error(f"RouterOS add_to_blocklist failed: {e}")
            return False, f"RouterOS: {e}"

    async def remove_from_blocklist(self, ip: str) -> bool:
        list_name = self.connector.address_list_name or "ghostwire-blocked"
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                # Find the entry
                resp = await client.get(
                    f"{self._get_base_url()}/ip/firewall/address-list",
                    auth=self._get_auth(),
                    params={"list": list_name, "address": ip},
                )
                if resp.status_code == 200:
                    entries = resp.json()
                    for entry in entries:
                        entry_id = entry.get(".id")
                        if entry_id:
                            await client.delete(
                                f"{self._get_base_url()}/ip/firewall/address-list/{entry_id}",
                                auth=self._get_auth(),
                            )
                    return True
                return False
        except Exception as e:
            logger.error(f"RouterOS remove_from_blocklist failed: {e}")
            return False

    async def get_blocklist(self) -> list[str]:
        list_name = self.connector.address_list_name or "ghostwire-blocked"
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.get(
                    f"{self._get_base_url()}/ip/firewall/address-list",
                    auth=self._get_auth(),
                    params={"list": list_name},
                )
                if resp.status_code == 200:
                    return [e.get("address", "") for e in resp.json()]
                return []
        except Exception as e:
            logger.error(f"RouterOS get_blocklist failed: {e}")
            return []


class UniFiConnector(BaseFirewallConnector):
    """Ubiquiti UniFi Network Application API connector (v1 Integration API with zones)."""

    def _get_base_url(self) -> str:
        port = self.port or 443
        return f"https://{self.host}:{port}"

    def _get_headers(self) -> dict:
        """Get headers with API key authentication."""
        api_key = decrypt_data(self.connector.api_key) if self.connector.api_key else ""
        return {
            "X-API-KEY": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _get_list_base_name(self) -> str:
        """Get the base name for traffic matching lists (without IPv4/IPv6 suffix)."""
        name = self.connector.address_list_name or "Ghostwire Block"
        # Strip existing IPv4/IPv6 suffix if present so we can re-derive
        for suffix in (" IPv4", " IPv6"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
                break
        return name

    def _get_list_name_ipv4(self) -> str:
        return f"{self._get_list_base_name()} IPv4"

    def _get_list_name_ipv6(self) -> str:
        return f"{self._get_list_base_name()} IPv6"

    def _get_policy_name_ipv4(self) -> str:
        return "Ghostwire Drop IPv4"

    def _get_policy_name_ipv6(self) -> str:
        return "Ghostwire Drop IPv6"

    @staticmethod
    def _is_ipv6(ip: str) -> bool:
        """Check whether an IP string is IPv6."""
        try:
            return isinstance(ipaddress.ip_address(ip), ipaddress.IPv6Address)
        except ValueError:
            return False

    async def _get_site_uuid(self, client: httpx.AsyncClient) -> str | None:
        """Get the site UUID from site name/id. New API requires UUID."""
        site_ref = self.connector.site_id or "default"

        resp = await client.get(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites",
            headers=self._get_headers(),
        )
        if resp.status_code != 200:
            logger.error(f"UniFi: failed to list sites: HTTP {resp.status_code}")
            return None

        data = resp.json()
        sites = data.get("data", [])

        for site in sites:
            # Match by internalReference (old name like "default") or by name or by id
            if site.get("internalReference") == site_ref or site.get("name") == site_ref or site.get("id") == site_ref:
                return site.get("id")

        # If only one site, use it
        if len(sites) == 1:
            return sites[0].get("id")

        logger.error(f"UniFi: could not find site '{site_ref}'")
        return None

    async def test_connection(self) -> dict:
        findings: list[dict] = []
        try:
            async with httpx.AsyncClient(verify=False, timeout=15) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                # 1. Basic connectivity
                resp = await client.get(
                    f"{self._get_base_url()}/proxy/network/integration/v1/sites",
                    headers=self._get_headers(),
                )
                if resp.status_code == 401:
                    return {"success": False, "error": "Invalid API key", "findings": []}
                if resp.status_code == 403:
                    return {"success": False, "error": "API key lacks permission", "findings": []}
                if resp.status_code != 200:
                    return {"success": False, "error": f"HTTP {resp.status_code}", "findings": []}

                data = resp.json()
                sites = data.get("data", [])
                site_count = data.get("totalCount", len(sites))
                site_names = [s.get("name", "Unknown") for s in sites[:3]]
                findings.append(
                    {
                        "item": "API Connection",
                        "status": "ok",
                        "detail": f"{site_count} site(s): {', '.join(site_names)}",
                    }
                )

                # Resolve site UUID
                site_uuid = await self._get_site_uuid(client)
                if not site_uuid:
                    findings.append({"item": "Site", "status": "error", "detail": "Could not resolve site UUID"})
                    return {"success": False, "error": "Could not resolve site UUID", "findings": findings}
                findings.append({"item": "Site UUID", "status": "ok", "detail": site_uuid})

                # 2. Check traffic matching lists
                resp = await client.get(
                    f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists",
                    headers=self._get_headers(),
                )
                existing_lists: dict[str, str] = {}
                if resp.status_code == 200:
                    for lst in resp.json().get("data", []):
                        existing_lists[lst.get("name", "")] = lst.get("type", "")

                for label, name, _expected_type in [
                    ("IPv4 Address List", self._get_list_name_ipv4(), "IPV4_ADDRESSES"),
                    ("IPv6 Address List", self._get_list_name_ipv6(), "IPV6_ADDRESSES"),
                ]:
                    if name in existing_lists:
                        findings.append(
                            {"item": label, "status": "ok", "detail": f"'{name}' found ({existing_lists[name]})"}
                        )
                    else:
                        findings.append(
                            {
                                "item": label,
                                "status": "missing",
                                "detail": f"'{name}' not found — will be created on first sync/block",
                            }
                        )

                # 3. Check firewall policies
                resp = await client.get(
                    f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/firewall/policies",
                    headers=self._get_headers(),
                )
                existing_policies: set[str] = set()
                if resp.status_code == 200:
                    for pol in resp.json().get("data", []):
                        existing_policies.add(pol.get("name", ""))

                for label, name in [
                    ("IPv4 Drop Policy", self._get_policy_name_ipv4()),
                    ("IPv6 Drop Policy", self._get_policy_name_ipv6()),
                ]:
                    if name in existing_policies:
                        findings.append({"item": label, "status": "ok", "detail": f"'{name}' found"})
                    else:
                        findings.append(
                            {
                                "item": label,
                                "status": "missing",
                                "detail": f"'{name}' not found — will be created on first sync/block",
                            }
                        )

                # 4. Check firewall zones
                zones = await self._get_firewall_zones(client, site_uuid)
                if zones.get("external"):
                    findings.append({"item": "External Zone", "status": "ok", "detail": "Found"})
                else:
                    findings.append(
                        {"item": "External Zone", "status": "warning", "detail": "Not found — policy creation may fail"}
                    )

                info = f"Connected to UniFi v1 API ({site_count} site(s): {', '.join(site_names)})"
                return {"success": True, "info": info, "findings": findings}
        except Exception as e:
            return {"success": False, "error": str(e), "findings": findings}

    async def _get_or_create_traffic_matching_list(
        self,
        client: httpx.AsyncClient,
        site_uuid: str,
        list_name: str | None = None,
        list_type: str = "IPV4_ADDRESSES",
    ) -> str | None:
        """Get or create a Traffic Matching List for blocked IPs."""
        if list_name is None:
            list_name = self._get_list_name_ipv4()

        placeholder = "192.0.2.1" if list_type == "IPV4_ADDRESSES" else "2001:db8::1"

        # List existing traffic matching lists
        resp = await client.get(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists",
            headers=self._get_headers(),
        )
        if resp.status_code != 200:
            logger.error(f"UniFi: failed to list traffic matching lists: HTTP {resp.status_code} - {resp.text}")
            return None

        data = resp.json()
        lists = data.get("data", [])

        # Find existing list
        for lst in lists:
            if lst.get("name") == list_name and lst.get("type") == list_type:
                logger.info(f"UniFi: found existing traffic matching list '{list_name}'")
                return lst.get("id")

        # Create new list with a placeholder IP (required - can't be empty)
        resp = await client.post(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists",
            headers=self._get_headers(),
            json={
                "type": list_type,
                "name": list_name,
                "items": [{"type": "IP_ADDRESS", "value": placeholder}],
            },
        )
        if resp.status_code in (200, 201):
            data = resp.json()
            list_id = data.get("id")
            if list_id:
                logger.info(f"UniFi: created traffic matching list '{list_name}' (ID: {list_id})")
                return list_id

        logger.error(f"UniFi: failed to create traffic matching list: {resp.status_code} - {resp.text}")
        return None

    async def _get_traffic_matching_list(self, client: httpx.AsyncClient, site_uuid: str, list_id: str) -> dict | None:
        """Get traffic matching list details by ID."""
        resp = await client.get(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists/{list_id}",
            headers=self._get_headers(),
        )
        if resp.status_code == 200:
            return resp.json()
        return None

    async def _get_firewall_zones(self, client: httpx.AsyncClient, site_uuid: str) -> dict:
        """Get firewall zones - returns dict with 'external' and 'internal' zone IDs."""
        resp = await client.get(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/firewall/zones",
            headers=self._get_headers(),
        )
        if resp.status_code != 200:
            logger.error(f"UniFi: failed to list firewall zones: HTTP {resp.status_code}")
            return {}

        data = resp.json()
        zones = data.get("data", [])

        result = {}
        for zone in zones:
            name = zone.get("name", "").lower()
            zone_id = zone.get("id")
            # Look for External/WAN zone and Internal/LAN zone
            if "external" in name or "wan" in name or "internet" in name:
                result["external"] = zone_id
            elif "internal" in name or "lan" in name or "default" in name:
                result["internal"] = zone_id

        # If we didn't find named zones, use first two
        if not result and len(zones) >= 2:
            result["external"] = zones[0].get("id")
            result["internal"] = zones[1].get("id")

        return result

    async def _get_or_create_firewall_policy(
        self,
        client: httpx.AsyncClient,
        site_uuid: str,
        list_id: str,
        policy_name: str | None = None,
        ip_version: str = "IPV4",
    ) -> str | None:
        """Ensure a firewall policy exists that blocks traffic from the IP list."""
        if policy_name is None:
            policy_name = self._get_policy_name_ipv4()

        # List existing firewall policies
        resp = await client.get(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/firewall/policies",
            headers=self._get_headers(),
        )
        if resp.status_code != 200:
            logger.error(f"UniFi: failed to list firewall policies: HTTP {resp.status_code}")
            return None

        data = resp.json()
        policies = data.get("data", [])

        # Check if policy already exists
        for policy in policies:
            if policy.get("name") == policy_name:
                logger.info(f"UniFi: firewall policy '{policy_name}' already exists")
                return policy.get("id")

        # Get firewall zones
        zones = await self._get_firewall_zones(client, site_uuid)
        if not zones.get("external"):
            logger.error("UniFi: could not find External/WAN firewall zone")
            return None

        # Create new firewall policy - block traffic from our IP list coming from external zone
        policy_payload = {
            "enabled": True,
            "name": policy_name,
            "description": "Automatically block threat IPs detected by Ghostwire Proxy",
            "action": {"type": "BLOCK"},
            "source": {
                "zoneId": zones["external"],
                "trafficFilter": {
                    "type": "IP_ADDRESS",
                    "ipAddressFilter": {
                        "type": "TRAFFIC_MATCHING_LIST",
                        "matchOpposite": False,
                        "trafficMatchingListId": list_id,
                    },
                },
            },
            "destination": {
                "zoneId": zones.get("internal", zones["external"]),  # Fallback to external if no internal
            },
            "ipProtocolScope": {"ipVersion": ip_version},
            "loggingEnabled": True,
        }

        logger.info(f"UniFi: creating firewall policy: {policy_payload}")

        resp = await client.post(
            f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/firewall/policies",
            headers=self._get_headers(),
            json=policy_payload,
        )

        if resp.status_code in (200, 201):
            data = resp.json()
            policy_id = data.get("id")
            if policy_id:
                logger.info(f"UniFi: created firewall policy '{policy_name}' (ID: {policy_id})")
                return policy_id

        logger.error(f"UniFi: failed to create firewall policy: {resp.status_code} - {resp.text}")
        return None

    async def ensure_firewall_rule(self) -> dict:
        """Public method to ensure both IPv4 and IPv6 firewall policies exist."""
        try:
            async with httpx.AsyncClient(verify=False, timeout=20) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                site_uuid = await self._get_site_uuid(client)
                if not site_uuid:
                    return {"success": False, "error": "Could not get site UUID"}

                results = {}
                for label, list_name, list_type, policy_name, ip_ver in [
                    ("ipv4", self._get_list_name_ipv4(), "IPV4_ADDRESSES", self._get_policy_name_ipv4(), "IPV4"),
                    ("ipv6", self._get_list_name_ipv6(), "IPV6_ADDRESSES", self._get_policy_name_ipv6(), "IPV6"),
                ]:
                    list_id = await self._get_or_create_traffic_matching_list(client, site_uuid, list_name, list_type)
                    if not list_id:
                        results[label] = {"success": False, "error": f"Could not get or create '{list_name}'"}
                        continue
                    policy_id = await self._get_or_create_firewall_policy(
                        client, site_uuid, list_id, policy_name, ip_ver
                    )
                    if not policy_id:
                        results[label] = {"success": False, "error": f"Could not get or create '{policy_name}'"}
                        continue
                    results[label] = {"success": True, "list_id": list_id, "policy_id": policy_id}

                all_ok = all(r.get("success") for r in results.values())
                return {
                    "success": all_ok,
                    "results": results,
                    "message": "IPv4 and IPv6 firewall policies are active" if all_ok else "Some policies failed",
                }
        except Exception as e:
            logger.error(f"UniFi ensure_firewall_rule failed: {e}")
            return {"success": False, "error": str(e)}

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        """Add IP to the correct UniFi traffic matching list (IPv4 or IPv6) and ensure blocking policy exists."""
        is_v6 = self._is_ipv6(ip)
        list_name = self._get_list_name_ipv6() if is_v6 else self._get_list_name_ipv4()
        list_type = "IPV6_ADDRESSES" if is_v6 else "IPV4_ADDRESSES"
        policy_name = self._get_policy_name_ipv6() if is_v6 else self._get_policy_name_ipv4()
        ip_version = "IPV6" if is_v6 else "IPV4"

        try:
            async with httpx.AsyncClient(verify=False, timeout=20) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                site_uuid = await self._get_site_uuid(client)
                if not site_uuid:
                    logger.error("UniFi: could not get site UUID")
                    return False, "UniFi: could not get site UUID"

                list_id = await self._get_or_create_traffic_matching_list(client, site_uuid, list_name, list_type)
                if not list_id:
                    logger.error(f"UniFi: could not get or create traffic matching list '{list_name}'")
                    return False, f"UniFi: could not get or create list '{list_name}'"

                # Ensure firewall policy exists
                policy_id = await self._get_or_create_firewall_policy(
                    client, site_uuid, list_id, policy_name, ip_version
                )
                if not policy_id:
                    logger.warning(
                        f"UniFi: could not ensure firewall policy '{policy_name}' - IPs added but may not be blocked"
                    )

                # Get current list items
                current_list = await self._get_traffic_matching_list(client, site_uuid, list_id)
                if not current_list:
                    logger.error("UniFi: could not fetch traffic matching list")
                    return False, "UniFi: could not fetch traffic matching list"

                items = current_list.get("items", [])
                existing_ips = [item.get("value") for item in items if item.get("type") == "IP_ADDRESS"]

                if ip in existing_ips:
                    logger.info(f"UniFi: IP {ip} already in blocklist")
                    return True, ""

                # Add new IP to items
                items.append({"type": "IP_ADDRESS", "value": ip})

                # Update the list
                resp = await client.put(
                    f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists/{list_id}",
                    headers=self._get_headers(),
                    json={
                        "type": list_type,
                        "name": list_name,
                        "items": items,
                    },
                )
                raw_response = f"HTTP {resp.status_code}: {resp.text[:500]}"
                if resp.status_code == 200:
                    logger.info(f"UniFi: added IP {ip} to {list_name}")
                    return True, raw_response

                logger.error(f"UniFi add_to_blocklist: {raw_response}")
                return False, raw_response
        except Exception as e:
            logger.error(f"UniFi add_to_blocklist failed: {e}")
            return False, f"UniFi: {e}"

    async def remove_from_blocklist(self, ip: str) -> bool:
        """Remove IP from the correct UniFi traffic matching list."""
        is_v6 = self._is_ipv6(ip)
        list_name = self._get_list_name_ipv6() if is_v6 else self._get_list_name_ipv4()
        list_type = "IPV6_ADDRESSES" if is_v6 else "IPV4_ADDRESSES"
        placeholder = "2001:db8::1" if is_v6 else "192.0.2.1"

        try:
            async with httpx.AsyncClient(verify=False, timeout=15) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                site_uuid = await self._get_site_uuid(client)
                if not site_uuid:
                    return False

                list_id = await self._get_or_create_traffic_matching_list(client, site_uuid, list_name, list_type)
                if not list_id:
                    return False

                # Get current list items
                current_list = await self._get_traffic_matching_list(client, site_uuid, list_id)
                if not current_list:
                    return False

                items = current_list.get("items", [])
                new_items = [item for item in items if item.get("value") != ip]

                if len(new_items) == len(items):
                    logger.warning(f"UniFi: IP {ip} not in blocklist")
                    return True

                # Ensure at least one item (can't be empty)
                if not new_items:
                    new_items = [{"type": "IP_ADDRESS", "value": placeholder}]

                # Update the list
                resp = await client.put(
                    f"{self._get_base_url()}/proxy/network/integration/v1/sites/{site_uuid}/traffic-matching-lists/{list_id}",
                    headers=self._get_headers(),
                    json={
                        "type": list_type,
                        "name": list_name,
                        "items": new_items,
                    },
                )
                if resp.status_code == 200:
                    logger.info(f"UniFi: removed IP {ip} from {list_name}")
                    return True

                logger.error(f"UniFi remove_from_blocklist: HTTP {resp.status_code} - {resp.text}")
                return False
        except Exception as e:
            logger.error(f"UniFi remove_from_blocklist failed: {e}")
            return False

    async def get_blocklist(self) -> list[str]:
        """Get list of blocked IPs from both IPv4 and IPv6 traffic matching lists."""
        all_ips: list[str] = []
        placeholders = {"192.0.2.1", "2001:db8::1"}
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                site_uuid = await self._get_site_uuid(client)
                if not site_uuid:
                    return []

                for list_name, list_type in [
                    (self._get_list_name_ipv4(), "IPV4_ADDRESSES"),
                    (self._get_list_name_ipv6(), "IPV6_ADDRESSES"),
                ]:
                    list_id = await self._get_or_create_traffic_matching_list(client, site_uuid, list_name, list_type)
                    if not list_id:
                        continue
                    current_list = await self._get_traffic_matching_list(client, site_uuid, list_id)
                    if current_list:
                        items = current_list.get("items", [])
                        all_ips.extend(
                            item.get("value")
                            for item in items
                            if item.get("type") == "IP_ADDRESS" and item.get("value") not in placeholders
                        )
                return all_ips
        except Exception as e:
            logger.error(f"UniFi get_blocklist failed: {e}")
            return []


class PfSenseConnector(BaseFirewallConnector):
    """pfSense REST API connector (requires pfSense API package)."""

    def _get_base_url(self) -> str:
        port = self.port or 443
        return f"https://{self.host}:{port}/api/v1"

    def _get_headers(self) -> dict:
        api_key = decrypt_data(self.connector.api_key) if self.connector.api_key else ""
        return {
            "Authorization": api_key,
            "Content-Type": "application/json",
        }

    async def test_connection(self) -> dict:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.get(
                    f"{self._get_base_url()}/system/version",
                    headers=self._get_headers(),
                )
                if resp.status_code == 200:
                    return {"success": True, "info": "Connected to pfSense"}
                return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.post(
                    f"{self._get_base_url()}/firewall/alias/entry",
                    headers=self._get_headers(),
                    json={
                        "name": self.connector.address_list_name or "ghostwire_blocked",
                        "address": [ip],
                        "detail": [comment or "Blocked by Ghostwire Proxy"],
                    },
                )
                if resp.status_code in (200, 201):
                    return True, ""
                return False, f"pfSense HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as e:
            logger.error(f"pfSense add_to_blocklist failed: {e}")
            return False, f"pfSense: {e}"

    async def remove_from_blocklist(self, ip: str) -> bool:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.delete(
                    f"{self._get_base_url()}/firewall/alias/entry",
                    headers=self._get_headers(),
                    json={
                        "name": self.connector.address_list_name or "ghostwire_blocked",
                        "address": [ip],
                    },
                )
                return resp.status_code in (200, 204)
        except Exception as e:
            logger.error(f"pfSense remove_from_blocklist failed: {e}")
            return False

    async def get_blocklist(self) -> list[str]:
        return []


class OPNsenseConnector(BaseFirewallConnector):
    """OPNsense REST API connector."""

    def _get_base_url(self) -> str:
        port = self.port or 443
        return f"https://{self.host}:{port}/api"

    def _get_auth(self) -> tuple[str, str]:
        api_key = decrypt_data(self.connector.api_key) if self.connector.api_key else ""
        password = decrypt_data(self.connector.password) if self.connector.password else ""
        return (api_key, password)

    async def test_connection(self) -> dict:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                resp = await client.get(
                    f"{self._get_base_url()}/core/firmware/status",
                    auth=self._get_auth(),
                )
                if resp.status_code == 200:
                    return {"success": True, "info": "Connected to OPNsense"}
                return {"success": False, "error": f"HTTP {resp.status_code}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def add_to_blocklist(self, ip: str, comment: str = "") -> tuple[bool, str]:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                alias_name = self.connector.address_list_name or "ghostwire_blocked"
                resp = await client.post(
                    f"{self._get_base_url()}/firewall/alias_util/add/{alias_name}",
                    auth=self._get_auth(),
                    json={"address": ip},
                )
                if resp.status_code == 200:
                    return True, ""
                return False, f"OPNsense HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as e:
            logger.error(f"OPNsense add_to_blocklist failed: {e}")
            return False, f"OPNsense: {e}"

    async def remove_from_blocklist(self, ip: str) -> bool:
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:  # noqa: S501  LAN firewalls ship self-signed certs; there is no per-connector CA setting yet
                alias_name = self.connector.address_list_name or "ghostwire_blocked"
                resp = await client.post(
                    f"{self._get_base_url()}/firewall/alias_util/delete/{alias_name}",
                    auth=self._get_auth(),
                    json={"address": ip},
                )
                return resp.status_code == 200
        except Exception as e:
            logger.error(f"OPNsense remove_from_blocklist failed: {e}")
            return False

    async def get_blocklist(self) -> list[str]:
        return []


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

    The token is the connector's API key or, when that is empty, the enabled Cloudflare
    DNS provider's. It needs Zone WAF Edit and Account Filter Lists Edit (the API calls
    them "Zone WAF Write" and "Account Rule Lists Write") besides Zone Read.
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

    @staticmethod
    def _asn_clause(asns: list[int]) -> str:
        return f" or (ip.src.asnum in {{{' '.join(str(a) for a in sorted(set(asns)))}}})"

    def _expression(self, current: str | None, asns: list[int] | None) -> str:
        """The rule's expression: ``current`` (whatever else it blocks is kept) with the list
        check added if missing, and ending in the banned-networks clause for ``asns``.

        ``asns`` None means the networks last sent (``asn_synced``), so a rule created or
        repaired between syncs gets them straight away. Only the exact clause Ghostwire last
        wrote is replaced, and only at the end: an adopted rule's own ASN conditions are kept.
        """
        check = f"(ip.src in ${self._list_name()})"
        previous = self._synced_asns()
        expression = current or check
        if current and previous:
            numbers = r"\s+".join(str(a) for a in sorted(set(previous)))
            ours = re.compile(r"\s+or\s+\(ip\.src\.asnum in \{\s*" + numbers + r"\s*\}\)\s*\Z")
            expression = ours.sub("", expression)
        if asns is None:
            asns = previous or []
        if f"${self._list_name()}" not in expression:
            expression = f"({expression}) or {check}"
        if asns:
            expression += self._asn_clause(asns)
        return expression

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
                for zone in zones:
                    resp = await c.get(f"/zones/{zone['id']}/rulesets/phases/http_request_firewall_custom/entrypoint")
                    rules = [] if resp.status_code == 404 else self._ok(resp)["result"].get("rules", [])
                    rule = next((r for r in rules if r.get("description") == self.RULE_NAME), None)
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
            return {"success": True, "info": f"Connected to Cloudflare ({len(zones)} zone(s))", "findings": findings}
        except Exception as e:
            return {"success": False, "error": str(e), "findings": findings}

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


def get_connector(connector: FirewallConnector) -> BaseFirewallConnector:
    """Factory to get the appropriate connector instance."""
    connectors = {
        "routeros": RouterOSConnector,
        "unifi": UniFiConnector,
        "pfsense": PfSenseConnector,
        "opnsense": OPNsenseConnector,
        "cloudflare": CloudflareConnector,
    }
    cls = connectors.get(connector.connector_type)
    if not cls:
        raise ValueError(f"Unknown connector type: {connector.connector_type}")
    return cls(connector)


async def assign_to_firewalls(
    db: AsyncSession, pending: list[FirewallBlocklist], connectors: list[FirewallConnector]
) -> list[FirewallBlocklist]:
    """Give each firewall its own row for a ban that names none; returns the rows to push.

    A ban the threat system queues is for every firewall. Split into a row per firewall,
    each is pushed, retried and unblocked (remove_everywhere) on its own, and the
    blocklist records where the ban stands on the router, the Cloudflare WAF and so on.
    """
    pending = list(pending)
    for entry in [e for e in pending if e.connector_id is None]:
        on = set(
            (
                await db.execute(
                    select(FirewallBlocklist.connector_id).where(
                        FirewallBlocklist.ip_address == entry.ip_address,
                        FirewallBlocklist.status.in_(["pending", "pushed"]),
                        FirewallBlocklist.connector_id.is_not(None),
                    )
                )
            ).scalars()
        )
        missing = [c for c in connectors if c.id not in on]
        if not missing:
            entry.status = "skipped"
            entry.error_message = "Already on every firewall"
            pending.remove(entry)
            continue
        entry.connector_id = missing[0].id
        for connector in missing[1:]:
            row = FirewallBlocklist(
                threat_actor_id=entry.threat_actor_id,
                ip_address=entry.ip_address,
                connector_id=connector.id,
                status="pending",
            )
            db.add(row)
            pending.append(row)
    return pending


async def sync_blocklist(db: AsyncSession, connector_id: str | None = None, notify: bool = True) -> dict:
    """Push pending blocklist entries to every enabled firewall.

    The firewall-push task in main.py runs this whenever an automatic ban is committed
    and once a minute, with ``notify=False``: the ban itself already sent its push
    notification, so a second one per IP would only repeat it.

    Each entry is committed as soon as it is pushed, so the UI shows it straight away
    and a pass that is cut short keeps what it did. A firewall that fails
    MAX_FAILURES_PER_PASS pushes in a row is skipped for the rest of the pass; its
    entries stay pending for the next one.

    A ban the threat system queues names no firewall: it is for all of them. Each
    enabled firewall gets its own row for it first, so each is pushed, retried and
    later unblocked (remove_everywhere) on its own; one row shared by two firewalls
    recorded only the last, and an unblock left the IP on the other.
    """
    query = select(FirewallBlocklist).where(FirewallBlocklist.status == "pending").order_by(FirewallBlocklist.id)
    if connector_id:
        query = query.where(FirewallBlocklist.connector_id == connector_id)
    pending = list((await db.execute(query)).scalars().all())
    if not pending:
        return {"synced": 0, "failed": 0}

    conn_query = select(FirewallConnector).where(FirewallConnector.enabled == True)
    if connector_id:
        conn_query = conn_query.where(FirewallConnector.id == connector_id)
    connectors = (await db.execute(conn_query)).scalars().all()
    if not connectors:
        return {"synced": 0, "failed": 0}
    by_id = {c.id: c for c in connectors}

    pending = await assign_to_firewalls(db, pending, connectors)
    await db.commit()

    synced = 0
    failed = 0
    failures_in_a_row = dict.fromkeys(by_id, 0)
    instances: dict[str, BaseFirewallConnector] = {}

    for entry in pending:
        connector = by_id.get(entry.connector_id)
        if connector is None or failures_in_a_row[connector.id] >= MAX_FAILURES_PER_PASS:
            continue  # its firewall is turned off, or not answering this pass
        if not is_bannable(entry.ip_address):
            entry.status = "skipped"
            entry.error_message = "Not a public address; never pushed to a firewall"
            await db.commit()
            continue
        try:
            instance = instances.setdefault(connector.id, get_connector(connector))
            success, response_msg = await instance.add_to_blocklist(entry.ip_address, "Ghostwire threat score block")
        except Exception as e:
            success, response_msg = False, f"{connector.name}: {e}"
        entry.raw_response = response_msg  # Always store vendor response
        if success:
            now = datetime.now(UTC)
            entry.status = "pushed"
            entry.pushed_at = now
            entry.error_message = None
            connector.last_sync_at = now
            failures_in_a_row[connector.id] = 0
            synced += 1
            if notify:
                try:
                    from app.services.push_service import push_service

                    await push_service.notify_ip_blocked(
                        ip=entry.ip_address,
                        reason=f"Blocked on {connector.name} ({connector.connector_type})",
                        duration="firewall ban",
                    )
                except Exception as push_err:
                    logger.debug(f"Push notification skipped: {push_err}")
        else:
            entry.error_message = (response_msg or f"Failed to push to {connector.name} (no details)")[:500]
            failures_in_a_row[connector.id] += 1
            failed += 1
            logger.warning("Firewall push failed: %s → %s: %s", entry.ip_address, connector.name, response_msg)
        await db.commit()

    return {"synced": synced, "failed": failed}
