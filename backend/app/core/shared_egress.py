"""Addresses that many unrelated people share at the same moment.

A VPN or privacy relay sends all of its users out through a small pool of exit addresses.
A scanner that rides one (Cloudflare WARP, cheap and free) moves to a new exit every few
requests, so blocking the address it just used stops nothing; but the same address is
also carrying ordinary visitors, iPhone users with iCloud Private Relay on among them, and
a block or a firewall ban (which reaches the Cloudflare list) locks every one of them out.

So probes from these ranges are still recorded and scored, and Cloudflare and the WAF still
refuse each bad request, but the threat response stops at "warned": no proxy block, no
firewall ban (threat_service.apply_response). An admin can still ban one by hand.

Cloudflare's own documentation and the egress seen on the live install: WARP and the
Private Relay egress Cloudflare runs leave from 104.28.0.0/16 and 2a09:bac0::/29.
"""

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class SharedRange:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    label: str


SHARED_EGRESS: tuple[SharedRange, ...] = tuple(
    SharedRange(ipaddress.ip_network(cidr), label)
    for cidr, label in (
        ("104.28.0.0/16", "Cloudflare WARP / iCloud Private Relay"),
        ("2a09:bac0::/29", "Cloudflare WARP / iCloud Private Relay"),
    )
)


def shared_egress(ip: str | None) -> str | None:
    """The service whose shared exit ``ip`` is, or None for an ordinary address."""
    if not ip:
        return None
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    for r in SHARED_EGRESS:
        if address.version == r.network.version and address in r.network:
            return r.label
    return None
