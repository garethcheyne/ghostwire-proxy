"""pfSense: bans go into an alias over the pfSense REST API package."""

import logging

import httpx

from app.core.security import decrypt_data
from app.services.firewalls.base import BaseFirewallConnector

logger = logging.getLogger(__name__)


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
