"""The services that can sit in front of a proxy host (CDNs, cloud WAFs, load balancers).

One entry per provider, read by the config generator (which header carries the
visitor's IP), the host schemas (which values are valid), the origin lock (who
may connect) and the UI (GET /api/edge/providers). Adding a provider is one entry
here; if it publishes its edge ranges, a fetcher in trusted_proxy_service as well.

Origin lock: a host can refuse every connection that does not come from its
provider's edge, so a visitor who finds the server's own IP can't go around the
CDN. Only providers whose edge ranges we know (fetched and verified) can offer
it: locking to a list we can't keep current would take sites offline.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class EdgeProvider:
    id: str
    label: str
    # The request header nginx's real_ip module reads the visitor's IP from.
    real_ip_header: str
    # Whether a host can be locked to this provider's edge (needs known ranges).
    lockable: bool
    description: str


EDGE_PROVIDERS: dict[str, EdgeProvider] = {
    p.id: p
    for p in (
        EdgeProvider(
            id="none",
            label="None — reached directly",
            # X-Forwarded-For is still right for a LAN load balancer, and is only
            # honoured from the trusted ranges anyway.
            real_ip_header="X-Forwarded-For",
            lockable=False,
            description="Visitors connect straight to this server.",
        ),
        EdgeProvider(
            id="cloudflare",
            label="Cloudflare",
            real_ip_header="CF-Connecting-IP",
            lockable=True,
            description="The DNS record is proxied (orange cloud) through Cloudflare.",
        ),
        EdgeProvider(
            id="imperva",
            label="Imperva / Incapsula",
            real_ip_header="Incap-Client-IP",
            # Its ranges are fetched, but locking to them hasn't been tested.
            lockable=False,
            description="Traffic arrives through Imperva's cloud WAF.",
        ),
        EdgeProvider(
            id="generic",
            label="Other reverse proxy / load balancer",
            real_ip_header="X-Forwarded-For",
            lockable=False,
            description="Another proxy or load balancer passes traffic on.",
        ),
    )
}

CDN_PROVIDERS: tuple[str, ...] = tuple(EDGE_PROVIDERS)

# Addresses the origin lock lets through when a host also allows the local network:
# LAN clients, Docker networks, the host itself.
LAN_RANGES: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
)


def get_provider(provider_id: str | None) -> EdgeProvider:
    return EDGE_PROVIDERS.get(provider_id or "none", EDGE_PROVIDERS["none"])


def is_lockable(provider_id: str | None) -> bool:
    return get_provider(provider_id).lockable


def edge_var(provider_id: str, allow_lan: bool) -> str:
    """The nginx variable that is "1" when the connection comes from the provider's
    edge (and, with allow_lan, the local network). Defined in _edge_origins.conf."""
    return f"$gw_edge_{provider_id}{'_lan' if allow_lan else ''}"


def origin_lock_error(provider_id: str | None, origin_lock: bool | None) -> str | None:
    """Why this combination can't be saved, or None if it can."""
    if origin_lock and not is_lockable(provider_id):
        provider = get_provider(provider_id)
        if provider.id == "none":
            return "Origin lock needs a front-facing CDN: choose the provider that fronts this host first"
        return f"Origin lock isn't available for {provider.label} yet"
    return None


def covering_domain(host_names: list[str], domains: list[str]) -> str | None:
    """The most specific domain in `domains` that covers every one of the host's names.

    A name is covered by "example.com" when it is example.com or ends in
    ".example.com" (a "*.example.com" wildcard counts too). A host with names on
    two different domains belongs to neither.
    """
    names = [n.lower().removeprefix("*.") for n in host_names or [] if n]
    if not names:
        return None
    best: str | None = None
    for domain in domains:
        d = domain.lower()
        if all(n == d or n.endswith("." + d) for n in names) and (best is None or len(d) > len(best)):
            best = d
    return best
