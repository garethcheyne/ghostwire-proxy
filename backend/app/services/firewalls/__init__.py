"""Firewall connectors: one module per kind of firewall. get_connector picks the class for a
connector row; app.services.firewall_service decides what to push and when."""

from app.models.firewall import FirewallConnector
from app.services.firewalls.base import BaseFirewallConnector
from app.services.firewalls.cloudflare import CLOUDFLARE_API, CloudflareConnector
from app.services.firewalls.opnsense import OPNsenseConnector
from app.services.firewalls.pfsense import PfSenseConnector
from app.services.firewalls.routeros import RouterOSConnector
from app.services.firewalls.unifi import UniFiConnector

__all__ = [
    "CLOUDFLARE_API",
    "BaseFirewallConnector",
    "CloudflareConnector",
    "OPNsenseConnector",
    "PfSenseConnector",
    "RouterOSConnector",
    "UniFiConnector",
    "get_connector",
]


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
