"""The interface every firewall connector implements."""

import logging

from app.models.firewall import FirewallConnector

logger = logging.getLogger(__name__)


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
