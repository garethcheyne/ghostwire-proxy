"""
OpenResty/Nginx configuration generation service.
Generates nginx server blocks from ProxyHost database records.
Supports multiple locations, caching, rate limiting, and custom headers.
"""

import asyncio
import glob
import ipaddress
import logging
import os
import re
import shutil
import socket
import subprocess
from datetime import UTC

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.edge_providers import EDGE_PROVIDERS, LAN_RANGES, edge_var, is_lockable
from app.core.files import remove_file, write_text
from app.core.security import decrypt_data
from app.models.access_list import AccessList
from app.models.certificate import Certificate
from app.models.proxy_host import ProxyHost, ProxyLocation
from app.services.load_balancing import (
    BACKUP_METHODS,
    DEFAULT_FAIL_TIMEOUT,
    DEFAULT_KEEPALIVE,
    DEFAULT_MAX_FAILS,
    DEFAULT_WEIGHT,
    LB_METHOD_LABELS,
    LB_METHODS,
    MAX_NEXT_UPSTREAM_TRIES,
    format_server_address,
)

# Which request header carries the true client IP for each front-facing service
# (app.core.edge_providers). nginx only honours these from addresses listed in
# set_real_ip_from (see proxy/nginx.conf), so a header from anyone else is ignored
# rather than trusted.
CDN_REAL_IP_HEADERS = {p.id: p.real_ip_header for p in EDGE_PROVIDERS.values()}

# Shared by every host: one geo block per lockable provider saying whether the
# connection came from its edge. Not a <uuid>.conf, so it is never pruned.
EDGE_ORIGINS_FILE = "_edge_origins.conf"


# Populated by generate_all_configs() before rendering, from
# trusted_proxy_service. Module-level because generate_server_block() is sync
# and can't await a lookup mid-render.
_TRUSTED_PROXY_RANGES: dict[str, list[str]] = {}


def set_trusted_proxy_ranges(ranges: dict) -> None:
    global _TRUSTED_PROXY_RANGES
    _TRUSTED_PROXY_RANGES = ranges or {}


# CVE mitigations that are on (cve_mitigation_service), loaded the same way. A failed load keeps the
# last value rather than clearing it, so a database hiccup can't quietly turn a mitigation off.
_CVE_MITIGATIONS: frozenset[str] = frozenset()


def set_cve_mitigations(names) -> None:
    global _CVE_MITIGATIONS
    _CVE_MITIGATIONS = frozenset(names or ())


# What disable_http2 neutralises in a host's own snippets, which otherwise go in verbatim: an
# `http2 on;` (made `http2 off;`, valid wherever the original was) and the old `listen … http2` flag.
_SNIPPET_HTTP2_ON = re.compile(r"(?<![\w$])http2\s+on\s*;")
_SNIPPET_LISTEN_HTTP2 = re.compile(r"(?<![\w$])(listen\s[^;]*?)\s+http2\b")


def _snippet_line(line: str) -> str:
    """A custom-snippet line with the active CVE mitigations applied (only the code before any #)."""
    if "disable_http2" not in _CVE_MITIGATIONS:
        return line
    code, sep, comment = line.partition("#")
    fixed = _SNIPPET_LISTEN_HTTP2.sub(r"\1", _SNIPPET_HTTP2_ON.sub("http2 off;", code))
    if fixed == code:
        return line
    return f"{fixed}{sep}{comment}".rstrip() + "  # HTTP/2 forced off: CVE mitigation disable_http2"


def _safe_id(id_str: str) -> str:
    """Convert UUID to nginx-safe identifier"""
    return id_str.replace('-', '_')


# The welcome page, as the body of a `location` block. Deliberately unbranded:
# it is what anyone gets for a hostname with no site, so it names no software. Served by the
# default site and, when chosen, to visitors an IP access list blocks.
_WELCOME_PAGE = [
    "        default_type text/html;",
    "        return 200 '<!DOCTYPE html>",
    "<html lang=\"en\">",
    "<head>",
    "    <meta charset=\"UTF-8\">",
    "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">",
    "    <title>Site not configured</title>",
    "    <style>",
    "        * { margin: 0; padding: 0; box-sizing: border-box; }",
    "        body { font-family: -apple-system, BlinkMacSystemFont, \"Segoe UI\", sans-serif;",
    "               background: #0f172a; color: #e2e8f0; display: flex; align-items: center;",
    "               justify-content: center; min-height: 100vh; }",
    "        .card { text-align: center; max-width: 480px; padding: 3rem; }",
    "        .icon { font-size: 4rem; margin-bottom: 1.5rem; }",
    "        h1 { font-size: 1.75rem; font-weight: 700; color: #22d3ee; margin-bottom: 0.5rem; }",
    "        p { color: #94a3b8; line-height: 1.6; }",
    "    </style>",
    "</head>",
    "<body>",
    "    <div class=\"card\">",
    "        <div class=\"icon\">&#128737;</div>",
    "        <h1>Site not configured</h1>",
    "        <p>No site has been configured for this hostname yet.</p>",
    "    </div>",
    "</body>",
    "</html>';",
]


def _generate_access_list_rules(host: ProxyHost, indent: str = "    ") -> list[str]:
    """nginx allow/deny lines for the host's IP access list.

    nginx checks them in order and the first match wins, then the last line
    settles everyone not listed: denied for a whitelist, allowed for a
    blacklist. At server level they cover every location, custom ones included.
    """
    if not host.access_list_id or not host.access_list:
        return []

    acl = host.access_list
    lines = [f"{indent}# IP access list: {acl.id} ({acl.mode})"]
    for entry in acl.entries or []:
        # Re-parse rather than trust the stored text: it goes straight into the config.
        try:
            network = ipaddress.ip_network(entry.ip_or_cidr.strip(), strict=False)
        except ValueError:
            logger.warning(f"Access list {acl.id}: skipping invalid entry {entry.ip_or_cidr!r}")
            continue
        verb = "allow" if entry.action == "allow" else "deny"
        lines.append(f"{indent}{verb} {network};")
    lines.append(f"{indent}{'deny' if acl.mode == 'whitelist' else 'allow'} all;")
    lines.append("")
    lines.extend(_generate_access_list_blocked_response(host, indent))
    return lines


def _generate_access_list_blocked_response(host: ProxyHost, indent: str = "    ") -> list[str]:
    """Send blocked visitors what the list asks for instead of nginx's bare 403.

    `deny` always answers 403, so the list's choice hangs off error_page 403.
    The Lua block pages (WAF, geo) write their own response before exiting, so
    error_page never replaces them; only the access list's deny lands here.
    """
    acl = host.access_list
    behavior = getattr(acl, "blocked_behavior", None) or "403"
    redirect_url = getattr(acl, "blocked_redirect_url", None)

    if behavior == "403" or (behavior == "redirect" and not redirect_url):
        return []
    if "403" in {str(code) for code in (getattr(host, "custom_error_pages", None) or {})}:
        logger.warning(
            f"Host {host.id}: its custom 403 page takes precedence over access list {acl.id}'s blocked response"
        )
        return []

    lines = [
        f"{indent}# Blocked by the IP access list: {behavior}",
        f"{indent}error_page 403 = @ip_access_blocked;",
        f"{indent}location @ip_access_blocked {{",
        # Without this the list's own `deny all` would refuse this location too,
        # and nginx would fall back to its plain 403.
        f"{indent}    allow all;",
    ]
    if behavior == "redirect":
        # 302, not 301: a list changes, and browsers keep a 301 for good
        lines.append(f"{indent}    return 302 {redirect_url};")
    elif behavior == "404":
        lines.append(f"{indent}    return 404;")
    elif behavior == "444":
        lines.append(f"{indent}    return 444;")
    else:
        lines.extend(_WELCOME_PAGE)
    lines.append(f"{indent}}}")
    lines.append("")
    return lines


def active_upstream_servers(host) -> list:
    """The host's enabled upstream servers, in config order."""
    return [s for s in (getattr(host, "upstream_servers", None) or []) if getattr(s, "enabled", True)]


def uses_upstream_group(host) -> bool:
    """True when "/" proxies to an upstream group rather than forward_host:port.

    A host with no enabled upstream servers keeps the plain single-backend
    config, byte for byte.
    """
    return bool(active_upstream_servers(host))


def upstream_name(host) -> str:
    return f"upstream_{_safe_id(host.id)}"


def _lb_method(host) -> str:
    method = getattr(host, "lb_method", None)
    return method if isinstance(method, str) and method in LB_METHODS else "round_robin"


def _upstream_keepalive(host) -> int:
    value = getattr(host, "upstream_keepalive", None)
    return value if isinstance(value, int) and value >= 0 else DEFAULT_KEEPALIVE


def _connection_map_var(host) -> str:
    # Kept short: nginx's default variables_hash_bucket_size (64) rejects long
    # variable names, so the id goes in without its dashes.
    return f"$gw_conn_{str(host.id).replace('-', '')}"


def _upstream_server_line(host, server, method: str) -> str:
    params = []
    weight = getattr(server, "weight", DEFAULT_WEIGHT)
    if isinstance(weight, int) and weight != DEFAULT_WEIGHT:
        params.append(f"weight={weight}")
    max_fails = getattr(server, "max_fails", DEFAULT_MAX_FAILS)
    if isinstance(max_fails, int) and max_fails != DEFAULT_MAX_FAILS:
        params.append(f"max_fails={max_fails}")
    fail_timeout = getattr(server, "fail_timeout", DEFAULT_FAIL_TIMEOUT)
    if isinstance(fail_timeout, int) and fail_timeout != DEFAULT_FAIL_TIMEOUT:
        params.append(f"fail_timeout={fail_timeout}s")
    max_conns = getattr(server, "max_conns", None)
    if isinstance(max_conns, int) and max_conns > 0:
        params.append(f"max_conns={max_conns}")
    # Validation refuses backup with hash/ip_hash/random; never let a stale row
    # render a config nginx would reject.
    if getattr(server, "backup", False) is True and method in BACKUP_METHODS:
        params.append("backup")
    manual_down = getattr(server, "down", False) is True
    auto_down = getattr(host, "lb_auto_down", False) is True and getattr(server, "auto_down", False) is True
    if manual_down or auto_down:
        params.append("down")

    address = format_server_address(str(server.host), server.port)
    line = f"    server {address}"
    if params:
        line += " " + " ".join(params)
    line += ";"
    if auto_down and not manual_down:
        line += "  # health check: down"
    return line


def generate_upstream_block(host: ProxyHost) -> str:
    """The upstream group for a load-balanced host ("" for a single backend).

    Order matters to nginx: the balancing method has to come before
    `keepalive`. The shared `zone` makes least_conn, random and max_conns count
    connections across all workers instead of per worker.
    """
    servers = active_upstream_servers(host)
    if not servers:
        return ""

    name = upstream_name(host)
    method = _lb_method(host)
    lines = [f"upstream {name} {{"]
    lines.append(f"    # Load balancing: {LB_METHOD_LABELS[method]}")
    lines.append(f"    zone {name} 64k;")
    directive = LB_METHODS[method]
    if directive:
        lines.append(f"    {directive}")
    for server in servers:
        lines.append(_upstream_server_line(host, server, method))
    keepalive = _upstream_keepalive(host)
    if keepalive > 0:
        lines.append(f"    keepalive {keepalive};")
    lines.append("}")
    return "\n".join(lines)


def generate_upstream_connection_map(host) -> str:
    """Per-host Connection header map for a keepalive upstream with WebSockets.

    The global $connection_upgrade map sends `close` for ordinary requests,
    which makes nginx drop every upstream keepalive connection. This one sends
    an empty Connection header instead (so the connection is reused) and still
    upgrades WebSocket requests.
    """
    if not uses_upstream_group(host) or _upstream_keepalive(host) <= 0:
        return ""
    if not getattr(host, "websockets_support", False):
        return ""
    return "\n".join(
        [
            f"map $http_upgrade {_connection_map_var(host)} {{",
            "    default upgrade;",
            "    ''      \"\";",
            "}",
        ]
    )


def generate_upstream_location_directives(host, indent: str = "    ") -> list[str]:
    """Directives the default location needs when it proxies to an upstream group."""
    servers = active_upstream_servers(host)
    if not servers:
        return []
    lines = []
    if _upstream_keepalive(host) > 0 and not getattr(host, "websockets_support", False):
        lines.append(f"{indent}# Reuse upstream connections (keepalive)")
        lines.append(f'{indent}proxy_set_header Connection "";')
    if len(servers) > 1:
        tries = min(len(servers), MAX_NEXT_UPSTREAM_TRIES)
        lines.append(f"{indent}# Try the next server when one fails (non-idempotent requests are not retried)")
        lines.append(f"{indent}proxy_next_upstream error timeout http_502 http_503 http_504;")
        lines.append(f"{indent}proxy_next_upstream_tries {tries};")
    return lines


def _rate_unit(period) -> str:
    """nginx takes r/s or r/m. The UI stores "1s" / "1m" ("100r/1s" fails nginx -t)."""
    unit = str(period or "s").strip().lower().lstrip("1")
    if unit in ("s", "sec", "second"):
        return "s"
    if unit in ("m", "min", "minute"):
        return "m"
    raise ValueError(f"Unsupported rate limit period: {period!r} (use 1s or 1m)")


def _generate_rate_limit_zone(host: ProxyHost) -> str:
    """Generate rate limit zone definition if host or any location has rate limiting enabled"""
    # Check if host has rate limiting enabled
    needs_rate_limit = host.rate_limit_enabled

    # Also check if any location has rate limiting enabled
    if not needs_rate_limit and host.locations:
        for loc in host.locations:
            if loc.enabled and loc.rate_limit_enabled:
                needs_rate_limit = True
                break

    if not needs_rate_limit:
        return ""

    zone_name = f"ratelimit_{_safe_id(host.id)}"
    rate = f"{int(host.rate_limit_requests)}r/{_rate_unit(host.rate_limit_period)}"
    return f"limit_req_zone $binary_remote_addr zone={zone_name}:10m rate={rate};"


def _generate_cache_path(host: ProxyHost) -> str:
    """Generate cache path definition if host or any location has caching enabled"""
    # Check if host has caching enabled
    needs_cache = host.cache_enabled

    # Also check if any location has caching enabled
    if not needs_cache and host.locations:
        for loc in host.locations:
            if loc.enabled and loc.cache_enabled:
                needs_cache = True
                break

    if not needs_cache:
        return ""

    zone_name = f"cache_{_safe_id(host.id)}"
    cache_path = f"/var/cache/nginx/{_safe_id(host.id)}"
    return f"proxy_cache_path {cache_path} levels=1:2 keys_zone={zone_name}:10m max_size=1g inactive=60m;"


def _generate_location_directive(location: ProxyLocation) -> str:
    """Generate nginx location directive based on match type"""
    path = location.path
    match_type = location.match_type

    modifier = {"exact": "= ", "regex": "~ ", "regex_case_insensitive": "~* "}.get(match_type, "")  # prefix: none
    return f"{modifier}{path}"


def _generate_access_phase(host: ProxyHost, indent: str = "        ") -> list[str]:
    """The Lua access phase for a proxied location: auth wall, then WAF (incl. honeypot).

    Every location that proxies to a backend must carry this: nginx does not
    inherit access_by_lua into a location from a sibling, so a custom location
    without it would skip the auth wall and the WAF. The auth portal's own
    locations (/__auth/, /api/auth-portal/) and the ACME challenge are the only
    ones left without it. IP access lists and host-level limit_req sit at
    server level and are inherited by every location.

    AI-agent detection is a GLOBAL, runtime-toggled feature (the agentdef_*
    settings), so it must be able to engage on every proxied host no matter the
    per-host WAF switch -- and the config can't know at generation time whether
    it's on. So the agent-detect access hook is always emitted. When the host
    runs the WAF (block_exploits), waf.access() already calls it, so it isn't
    added a second time; otherwise it's emitted on its own. Running the WAF
    itself stays gated on block_exploits, so a host that turned the WAF off
    still doesn't get WAF-rule evaluation -- only the agent-detect hook, which
    no-ops unless detection is enabled.
    """
    calls = []
    if host.auth_wall_id:
        calls.append("require('auth_wall').access()")
    if host.block_exploits:
        calls.append("require('waf').access()")  # also runs the honeypot and agent-detect
    else:
        calls.append("require('agent_detect').access()")

    if len(calls) == 1:
        return [f"{indent}access_by_lua_block {{ {calls[0]} }}"]
    lines = [f"{indent}access_by_lua_block {{"]
    lines.extend(f"{indent}    {c}" for c in calls)
    lines.append(f"{indent}}}")
    return lines


def _generate_location_block(location: ProxyLocation, host: ProxyHost, indent: str = "    ") -> list[str]:
    """Generate a single location block"""
    lines = []
    loc_directive = _generate_location_directive(location)
    backend = f"{location.forward_host}:{location.forward_port}"

    lines.append(f"{indent}location {loc_directive} {{")

    # Auth wall + WAF: same as the default location
    access_phase = _generate_access_phase(host, indent + "    ")
    if access_phase:
        lines.extend(access_phase)
        lines.append("")

    # Rate limiting
    if location.rate_limit_enabled:
        zone_name = f"ratelimit_{_safe_id(host.id)}"
        lines.append(f"{indent}    limit_req zone={zone_name} burst={location.rate_limit_burst} nodelay;")
        lines.append("")

    # Caching
    if location.cache_enabled:
        zone_name = f"cache_{_safe_id(host.id)}"
        lines.append(f"{indent}    proxy_cache {zone_name};")
        if location.cache_valid:
            lines.append(f"{indent}    proxy_cache_valid {location.cache_valid};")
        if location.cache_bypass:
            lines.append(f"{indent}    proxy_cache_bypass {location.cache_bypass};")
        lines.append("")

    # Custom headers (add_header)
    if location.custom_headers:
        for header, value in location.custom_headers.items():
            lines.append(f'{indent}    add_header {header} "{value}";')
        lines.append("")

    # Hide headers from upstream
    if location.hide_headers:
        for header in location.hide_headers:
            lines.append(f"{indent}    proxy_hide_header {header};")
        lines.append("")

    # Proxy pass
    lines.append(f"{indent}    proxy_pass {location.forward_scheme}://{backend};")
    lines.append(f"{indent}    proxy_http_version 1.1;")

    # Proxy headers (can be overridden)
    default_headers = {
        "Host": "$host",
        "X-Real-IP": "$remote_addr",
        "X-Forwarded-For": "$proxy_add_x_forwarded_for",
        "X-Forwarded-Proto": "$scheme",
        "X-Forwarded-Host": "$host",
        "X-Forwarded-Port": "$server_port",
    }

    # Override with custom proxy headers
    if location.proxy_headers:
        default_headers.update(location.proxy_headers)

    for header, value in default_headers.items():
        lines.append(f"{indent}    proxy_set_header {header} {value};")

    # WebSocket support
    if location.websockets_support:
        lines.append("")
        lines.append(f"{indent}    # WebSocket support")
        lines.append(f"{indent}    proxy_set_header Upgrade $http_upgrade;")
        lines.append(f"{indent}    proxy_set_header Connection $connection_upgrade;")

    # Timeouts
    lines.append("")
    lines.append(f"{indent}    proxy_connect_timeout {location.proxy_connect_timeout}s;")
    lines.append(f"{indent}    proxy_send_timeout {location.proxy_send_timeout}s;")
    lines.append(f"{indent}    proxy_read_timeout {location.proxy_read_timeout}s;")

    # Advanced config for this location
    if location.advanced_config:
        lines.append("")
        lines.append(f"{indent}    # Location advanced config")
        for line in location.advanced_config.strip().split("\n"):
            lines.append(f"{indent}    {_snippet_line(line)}")

    lines.append(f"{indent}}}")
    return lines


def _generate_default_location(host: ProxyHost, backend: str, indent: str = "    ") -> list[str]:
    """Generate the default (/) location block from host settings"""
    lines = []

    # Rate limiting for default location
    if host.rate_limit_enabled:
        zone_name = f"ratelimit_{_safe_id(host.id)}"
        lines.append(f"{indent}limit_req zone={zone_name} burst={host.rate_limit_burst} nodelay;")
        lines.append("")

    # Caching for default location
    if host.cache_enabled:
        zone_name = f"cache_{_safe_id(host.id)}"
        lines.append(f"{indent}proxy_cache {zone_name};")
        if host.cache_valid:
            lines.append(f"{indent}proxy_cache_valid {host.cache_valid};")
        if host.cache_bypass:
            lines.append(f"{indent}proxy_cache_bypass {host.cache_bypass};")
        lines.append("")

    lines.append(f"{indent}location / {{")

    # Auth wall + WAF (the same access phase every proxied location gets)
    lines.extend(_generate_access_phase(host, indent + "    "))

    # Proxy pass
    scheme = host.forward_scheme
    lines.append(f"{indent}    proxy_pass {scheme}://{backend};")
    lines.append(f"{indent}    proxy_http_version 1.1;")

    # Standard proxy headers
    lines.append(f"{indent}    proxy_set_header Host $host;")
    lines.append(f"{indent}    proxy_set_header X-Real-IP $remote_addr;")
    lines.append(f"{indent}    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
    lines.append(f"{indent}    proxy_set_header X-Forwarded-Proto $scheme;")
    lines.append(f"{indent}    proxy_set_header X-Forwarded-Host $host;")
    lines.append(f"{indent}    proxy_set_header X-Forwarded-Port $server_port;")

    # WebSocket support
    if host.websockets_support:
        lines.append("")
        lines.append(f"{indent}    # WebSocket support")
        lines.append(f"{indent}    proxy_set_header Upgrade $http_upgrade;")
        if generate_upstream_connection_map(host):
            # Keepalive-safe variant: empty Connection for ordinary requests
            lines.append(f"{indent}    proxy_set_header Connection {_connection_map_var(host)};")
        else:
            lines.append(f"{indent}    proxy_set_header Connection $connection_upgrade;")

    # Load balancing
    lb_lines = generate_upstream_location_directives(host, indent + "    ")
    if lb_lines:
        lines.append("")
        lines.extend(lb_lines)

    # Timeouts
    lines.append("")
    lines.append(f"{indent}    proxy_connect_timeout {host.proxy_connect_timeout}s;")
    lines.append(f"{indent}    proxy_send_timeout {host.proxy_send_timeout}s;")
    lines.append(f"{indent}    proxy_read_timeout {host.proxy_read_timeout}s;")

    # Advanced config for default location
    if host.advanced_config:
        lines.append("")
        lines.append(f"{indent}    # Advanced config")
        for line in host.advanced_config.strip().split("\n"):
            lines.append(f"{indent}    {_snippet_line(line)}")

    lines.append(f"{indent}}}")
    return lines


def _origin_lock_active(host: ProxyHost) -> bool:
    """Locked, to a provider that can be locked to, whose edge ranges we have.

    Without ranges the geo block would match nobody and take the host offline, so the
    lock is left out (fail open) and the UI shows the provider has no ranges."""
    provider = getattr(host, "cdn_provider", None) or "none"
    return (
        bool(getattr(host, "origin_lock", False))
        and is_lockable(provider)
        and bool(_TRUSTED_PROXY_RANGES.get(provider))
    )


def _generate_origin_lock(host: ProxyHost, indent: str = "    ") -> list[str]:
    """Refuse connections that don't come from the host's CDN edge (origin lock).

    Server-level rewrite_by_lua runs for every location (none sets its own), before
    the access phase, so the auth portal and custom locations are covered too. The
    check reads the geo variable from _edge_origins.conf, which tests the address
    that actually connected ($realip_remote_addr), never a header the client sent.
    """
    if not getattr(host, "origin_lock", False):
        return []
    provider = getattr(host, "cdn_provider", None) or "none"
    if not _origin_lock_active(host):
        logger.warning(f"Origin lock on {host.domain_names} left out: no usable edge ranges for {provider!r}")
        return [f"{indent}# Origin lock is on, but {provider} has no edge ranges yet: not enforced", ""]
    allow_lan = bool(getattr(host, "origin_lock_allow_lan", True))
    var = edge_var(provider, allow_lan).lstrip("$")
    who = f"{provider}'s edge{' and the local network' if allow_lan else ''}"
    return [
        f"{indent}# Origin lock: only {who} may connect",
        f"{indent}rewrite_by_lua_block {{ require('origin_lock').check('{var}', '{provider}') }}",
        "",
    ]


def generate_edge_origins_config() -> str:
    """The geo blocks the origin lock reads: one per lockable provider, with and without the LAN."""
    lines = [
        "# Generated by Ghostwire Proxy: which connections come from each CDN's edge.",
        "# Read by the origin lock (proxy/lua/origin_lock.lua). Do not edit.",
        "",
    ]
    for provider in EDGE_PROVIDERS.values():
        if not provider.lockable:
            continue
        ranges = _TRUSTED_PROXY_RANGES.get(provider.id) or []
        for allow_lan in (False, True):
            var = edge_var(provider.id, allow_lan)
            lines.append(f"geo $realip_remote_addr {var} {{")
            lines.append("    default 0;")
            for cidr in ranges:
                lines.append(f"    {cidr} 1;")
            if allow_lan:
                for cidr in LAN_RANGES:
                    lines.append(f"    {cidr} 1;")
            lines.append("}")
            lines.append("")
    return "\n".join(lines)


def _generate_server_block_content(
    host: ProxyHost, backend: str, is_https: bool = False, cert: Certificate | None = None, indent: str = "    "
) -> list[str]:
    """Generate server block content (shared between HTTP and HTTPS)"""
    lines = []

    # Recover the true visitor IP from whatever sits in front of this host.
    # Without the right header here, every request would be logged, geo-located,
    # rate-limited and threat-scored against the CDN's edge address instead of
    # the actual client.
    real_ip_header = CDN_REAL_IP_HEADERS.get(
        getattr(host, "cdn_provider", None) or "none",
        CDN_REAL_IP_HEADERS["none"],
    )
    cdn_provider = getattr(host, "cdn_provider", None) or "none"
    provider_ranges = _TRUSTED_PROXY_RANGES.get(cdn_provider) or []
    if provider_ranges:
        # Defining set_real_ip_from here overrides the inherited http-level list
        # entirely, which is what we want: a Cloudflare-fronted host should trust
        # a CF-Connecting-IP header from Cloudflare's edge and nobody else --
        # not from every other CDN's range, and not from the LAN.
        lines.append(f"{indent}# Trusted {cdn_provider} edge ranges")
        for cidr in provider_ranges:
            lines.append(f"{indent}set_real_ip_from {cidr};")
    lines.append(f"{indent}real_ip_header {real_ip_header};")
    lines.append(f"{indent}real_ip_recursive on;")
    lines.append("")
    lines.extend(_generate_origin_lock(host, indent))

    # Server-level settings
    lines.append(f"{indent}client_max_body_size {host.client_max_body_size};")

    if not host.proxy_buffering:
        lines.append(f"{indent}proxy_buffering off;")
    else:
        lines.append(f"{indent}proxy_buffer_size {host.proxy_buffer_size};")
        lines.append(f"{indent}proxy_buffers {host.proxy_buffers};")

    lines.append("")

    # Custom error pages
    if host.custom_error_pages:
        for code, page in host.custom_error_pages.items():
            lines.append(f"{indent}error_page {code} {page};")
        lines.append("")

    # Proxy host ID and honeypot flag for Lua
    lines.append(f'{indent}set $proxy_host_id "{host.id}";')
    lines.append(f'{indent}set $honeypot_enabled "{1 if host.honeypot_enabled else 0}";')
    lines.append("")

    # IP access list (if configured)
    lines.extend(_generate_access_list_rules(host, indent))

    # Auth wall (if configured)
    if host.auth_wall_id:
        lines.append(f"{indent}# Auth wall: {host.auth_wall_id}")
        lines.append(f'{indent}set $auth_wall_id "{host.auth_wall_id}";')
        # Auth type and name are fetched from API cache, but can be set here if available
        if hasattr(host, 'auth_wall') and host.auth_wall:
            lines.append(f'{indent}set $auth_wall_type "{host.auth_wall.auth_type or "multi"}";')
            lines.append(f'{indent}set $auth_wall_name "{host.auth_wall.name or "Protected"}";')
        else:
            lines.append(f'{indent}set $auth_wall_type "multi";')
            lines.append(f'{indent}set $auth_wall_name "Protected";')

    # Note: access_by_lua_block is now inside the default location (/)
    # This prevents auth from applying to /__auth/ and /api/auth-portal/ locations

    # Auth portal locations (static files and API) - only if auth wall is configured
    if host.auth_wall_id:
        # Get theme from auth wall config (default to 'default')
        theme = "default"
        if hasattr(host, 'auth_wall') and host.auth_wall and hasattr(host.auth_wall, 'theme'):
            theme = host.auth_wall.theme or "default"

        # Auth portal - Static assets (JS, CSS, images) with long cache
        lines.append(f"{indent}# Auth portal - Static assets (theme: {theme})")
        lines.append(f"{indent}location /__auth/assets/ {{")
        lines.append(f"{indent}    alias /var/www/auth-portal/{theme}/assets/;")
        lines.append(f"{indent}    add_header Cache-Control \"public, max-age=31536000, immutable\";")
        lines.append(f"{indent}}}")
        lines.append("")
        lines.append(f"{indent}location = /__auth/favicon.svg {{")
        lines.append(f"{indent}    alias /var/www/auth-portal/{theme}/favicon.svg;")
        lines.append(f"{indent}    add_header Cache-Control \"public, max-age=3600\";")
        lines.append(f"{indent}}}")
        lines.append("")
        # Auth portal - SPA fallback for client-side routes (e.g. /__auth/login)
        lines.append(f"{indent}# Auth portal - SPA fallback")
        lines.append(f"{indent}location /__auth/ {{")
        lines.append(f"{indent}    alias /var/www/auth-portal/{theme}/;")
        lines.append(f"{indent}    index index.html;")
        # The fallback is a URI, not a file: it must stay under /__auth/ so it lands back in
        # this location. A bare /index.html falls through to `location /` and the backend.
        lines.append(f"{indent}    try_files $uri $uri/ /__auth/index.html;")
        lines.append(f"{indent}    add_header Cache-Control \"no-cache\";")
        lines.append(f"{indent}}}")
        lines.append("")

        # API endpoints still proxied to backend
        lines.append(f"{indent}# Auth portal - API endpoints (NO auth check)")
        lines.append(f"{indent}location /api/auth-portal/ {{")
        lines.append(f"{indent}    set $auth_portal_api \"{settings.auth_portal_api_url.replace('http://', '')}\";")
        lines.append(f"{indent}    proxy_pass http://$auth_portal_api;")
        lines.append(f"{indent}    proxy_http_version 1.1;")
        lines.append(f"{indent}    proxy_set_header Host $host;")
        lines.append(f"{indent}    proxy_set_header X-Real-IP $remote_addr;")
        lines.append(f"{indent}    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;")
        lines.append(f"{indent}    proxy_set_header X-Forwarded-Proto $scheme;")
        lines.append(f"{indent}    proxy_set_header X-Forwarded-Host $host;")
        lines.append(f"{indent}")
        lines.append(f"{indent}    # Ensure cookies are passed through and not cached")
        lines.append(f"{indent}    proxy_pass_header Set-Cookie;")
        lines.append(f'{indent}    add_header Cache-Control "no-store, no-cache, must-revalidate";')
        lines.append(f"{indent}}}")
        lines.append("")

    # Traffic logging (if enabled)
    if host.traffic_logging_enabled:
        lines.append(f"{indent}# Traffic logging")
        lines.append(f"{indent}log_by_lua_file /usr/local/openresty/nginx/lua/traffic_logger.lua;")
        lines.append("")

    # Server-level advanced config
    if host.server_advanced_config:
        lines.append(f"{indent}# Server-level advanced config")
        for line in host.server_advanced_config.strip().split("\n"):
            lines.append(f"{indent}{_snippet_line(line)}")
        lines.append("")

    # ACME challenge location (always first on HTTP, also on HTTPS for good measure)
    lines.append(f"{indent}location /.well-known/acme-challenge/ {{")
    lines.append(f"{indent}    root /var/www/certbot;")
    if host.access_list_id:
        # Let's Encrypt must reach this whatever the host's IP access list says
        lines.append(f"{indent}    allow all;")
    lines.append(f"{indent}}}")
    lines.append("")

    # Custom locations (sorted by priority desc, then by specificity)
    locations = sorted(
        [loc for loc in (host.locations or []) if loc.enabled], key=lambda loc: (-loc.priority, -len(loc.path))
    )

    for location in locations:
        lines.extend(_generate_location_block(location, host, indent))
        lines.append("")

    # Default location (from host settings)
    lines.extend(_generate_default_location(host, backend, indent))

    return lines


def generate_server_block(host: ProxyHost, cert: Certificate | None = None) -> str:
    """Generate complete nginx server block for a proxy host"""
    domains = " ".join(host.domain_names)
    config_lines = []

    # Rate limit zone (placed before server block)
    rate_limit_zone = _generate_rate_limit_zone(host)
    if rate_limit_zone:
        config_lines.append(rate_limit_zone)
        config_lines.append("")

    # Cache path definition (placed before server block)
    cache_path = _generate_cache_path(host)
    if cache_path:
        config_lines.append(cache_path)
        config_lines.append("")

    # Upstream definition
    upstream_block = generate_upstream_block(host)
    if upstream_block:
        connection_map = generate_upstream_connection_map(host)
        if connection_map:
            config_lines.append(connection_map)
            config_lines.append("")
        config_lines.append(upstream_block)
        config_lines.append("")

    # Determine backend target: the upstream group when the host has enabled
    # upstream servers, otherwise the single forward host exactly as before.
    backend = upstream_name(host) if uses_upstream_group(host) else f"{host.forward_host}:{host.forward_port}"

    # HTTP server block
    config_lines.append("server {")
    config_lines.append("    listen 80;")
    config_lines.append(f"    server_name {domains};")
    config_lines.append("")

    # Check if we have a valid SSL cert
    has_valid_cert = cert and cert.certificate and cert.certificate_key

    if host.ssl_enabled and has_valid_cert:
        # Redirect HTTP to HTTPS (except ACME challenges)
        config_lines.append("    location /.well-known/acme-challenge/ {")
        config_lines.append("        root /var/www/certbot;")
        config_lines.append("    }")
        config_lines.append("")
        config_lines.append("    location / {")
        config_lines.append("        return 301 https://$host$request_uri;")
        config_lines.append("    }")
    else:
        # No SSL or no cert yet - serve content on HTTP
        config_lines.extend(_generate_server_block_content(host, backend, is_https=False))

    config_lines.append("}")
    config_lines.append("")

    # HTTPS server block - only if certificate has actual data
    if host.ssl_enabled and has_valid_cert:
        config_lines.append("server {")
        config_lines.append("    listen 443 ssl;")
        if host.http2_support and "disable_http2" in _CVE_MITIGATIONS:
            # The exposure check in cve/ looks for `http2 on;`, so this comment must not start with it.
            config_lines.append("    # HTTP/2 is off for this host: CVE mitigation disable_http2 (cve/README.md)")
        elif host.http2_support:
            config_lines.append("    http2 on;")
        config_lines.append(f"    server_name {domains};")
        config_lines.append("")

        # SSL certificate
        cert_path = f"/etc/nginx/certs/{cert.id}.crt"
        key_path = f"/etc/nginx/certs/{cert.id}.key"
        config_lines.append(f"    ssl_certificate {cert_path};")
        config_lines.append(f"    ssl_certificate_key {key_path};")
        config_lines.append("")

        # HSTS
        if host.hsts_enabled:
            hsts_value = "max-age=31536000"
            if host.hsts_subdomains:
                hsts_value += "; includeSubDomains"
            config_lines.append(f'    add_header Strict-Transport-Security "{hsts_value}" always;')
            config_lines.append("")

        # Server block content
        config_lines.extend(_generate_server_block_content(host, backend, is_https=True, cert=cert))

        config_lines.append("}")

    return "\n".join(config_lines)


async def write_certificate_files(cert: Certificate) -> None:
    """Write certificate files to disk"""
    if not cert.certificate or not cert.certificate_key:
        return

    cert_path = os.path.join(settings.certificates_path, f"{cert.id}.crt")
    key_path = os.path.join(settings.certificates_path, f"{cert.id}.key")

    # Write certificate
    chain = f"\n{cert.certificate_chain}" if cert.certificate_chain else ""
    await write_text(cert_path, cert.certificate + chain)

    # Write key (decrypt first)
    try:
        key_content = decrypt_data(cert.certificate_key)
    except Exception:
        key_content = cert.certificate_key  # Already decrypted or plain

    # Owner-only from the moment it is created.
    await write_text(key_path, key_content, private=True)


def ensure_default_certificate() -> bool:
    """Create the self-signed fallback certificate the default site serves on 443.

    `_default.conf` (and the kill switch) point at default.crt/default.key. On a
    fresh install nothing had created them, so every `nginx -t` failed and no
    proxy host could be saved. Existing files are kept, except one that names the
    proxy software (older installs made it with O=Ghostwire, then
    CN=ghostwire-proxy-default): anyone can fetch this certificate by connecting
    with an unknown hostname, so it must not say what is answering.
    """
    cert_dir = settings.certificates_path
    crt = os.path.join(cert_dir, "default.crt")
    key = os.path.join(cert_dir, "default.key")
    if os.path.exists(crt) and os.path.exists(key) and not _names_the_software(crt):
        return False
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(cert_dir, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    # Written beside the old pair and swapped in, so nginx never sees a key that
    # doesn't match its certificate.
    with open(key + ".new", "wb") as f:
        f.write(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    os.chmod(key + ".new", 0o600)
    with open(crt + ".new", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    os.replace(key + ".new", key)
    os.replace(crt + ".new", crt)
    logger.info("Created the self-signed default certificate for the default site")
    return True


def _names_the_software(crt_path: str) -> bool:
    """True if the certificate's subject or issuer mentions Ghostwire."""
    from cryptography import x509

    try:
        with open(crt_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
    except (OSError, ValueError):
        return False  # unreadable: leave it alone rather than replace a cert we don't understand
    names = (cert.subject.rfc4514_string() + "," + cert.issuer.rfc4514_string()).lower()
    return "ghostwire" in names


async def generate_default_site_config(db: AsyncSession) -> str:
    """Generate the default site nginx config for direct IP / unknown host access.

    Behaviors:
    - congratulations: Show a Ghostwire Proxy welcome page
    - redirect: 301 redirect to a configured URL
    - 404: Return 404 Not Found
    - 444: Drop the connection (no response)
    """
    # The fallback certificate it serves on 443
    try:
        ensure_default_certificate()
    except OSError as e:
        logger.error(f"Could not create the default certificate: {e}")
    from app.models.setting import Setting

    # Read settings from DB
    behavior = "congratulations"
    redirect_url = ""

    result = await db.execute(select(Setting).where(Setting.key == "default_site_behavior"))
    setting = result.scalar_one_or_none()
    if setting:
        behavior = setting.value

    result = await db.execute(select(Setting).where(Setting.key == "default_site_redirect_url"))
    setting = result.scalar_one_or_none()
    if setting and setting.value:
        redirect_url = setting.value

    if behavior == "redirect":
        # Second line of defence: the value goes into `return 301 ...;` unquoted.
        from app.schemas.access_list import _check_redirect_url

        try:
            redirect_url = _check_redirect_url(redirect_url) or ""
        except ValueError:
            redirect_url = ""
        if not redirect_url:
            logger.error("Default site redirect URL is missing or unsafe; serving the welcome page instead")
            behavior = "congratulations"

    lines = [
        "# Default site — handles direct IP access and unknown hostnames",
        "# Auto-generated by Ghostwire Proxy — do not edit manually",
        "server {",
        "    listen 80 default_server;",
        "    listen 443 ssl default_server;",
        "    server_name _;",
        "",
        "    # Self-signed fallback cert for HTTPS on default site",
        "    ssl_certificate /etc/nginx/certs/default.crt;",
        "    ssl_certificate_key /etc/nginx/certs/default.key;",
        "",
        "    # Serve ACME challenges for hosts that don't have a server block yet",
        "    location /.well-known/acme-challenge/ {",
        "        root /var/www/certbot;",
        "    }",
        "",
    ]

    # The behaviours below live inside `location /`: a server-level `return` runs before nginx
    # picks a location, so it would also answer the ACME challenge above.
    if behavior == "redirect" and redirect_url:
        lines.extend(
            [
                "    location / {",
                f"        return 301 {redirect_url};",
                "    }",
            ]
        )
    elif behavior == "404":
        lines.extend(
            [
                "    location / {",
                "        return 404;",
                "    }",
            ]
        )
    elif behavior == "444":
        lines.extend(
            [
                "    location / {",
                "        # Drop connection — send no response",
                "        return 444;",
                "    }",
            ]
        )
    else:
        # congratulations (default) — show welcome page
        lines.extend(
            [
                "    location / {",
                *_WELCOME_PAGE,
                "    }",
            ]
        )

    lines.append("}")
    return "\n".join(lines) + "\n"


async def generate_all_configs(db: AsyncSession) -> list[str]:
    """Generate all proxy host configurations"""
    # Get all enabled proxy hosts with their locations and auth walls
    result = await db.execute(
        select(ProxyHost)
        .options(
            selectinload(ProxyHost.upstream_servers),
            selectinload(ProxyHost.locations),
            selectinload(ProxyHost.auth_wall),
            selectinload(ProxyHost.access_list).selectinload(AccessList.entries),
        )
        .where(ProxyHost.enabled == True)
    )
    hosts = result.scalars().all()

    # Load the CDN edge ranges once per generation run so each server block can
    # scope its own trust list.
    try:
        from app.services.trusted_proxy_service import get_ranges

        set_trusted_proxy_ranges(await get_ranges(db))
    except Exception as e:
        logger.warning(f"Could not load trusted proxy ranges: {e}")

    try:
        from app.services.cve_mitigation_service import active_mitigations

        set_cve_mitigations(await active_mitigations(db))
    except Exception as e:
        logger.error(f"Could not load CVE mitigations, keeping the last ones ({sorted(_CVE_MITIGATIONS)}): {e}")

    generated_files = []

    # The edge ranges every origin-locked host reads
    edge_path = os.path.join(settings.nginx_config_path, EDGE_ORIGINS_FILE)
    await write_text(edge_path, generate_edge_origins_config())
    generated_files.append(edge_path)

    # Generate default site config
    default_conf = await generate_default_site_config(db)
    default_path = os.path.join(settings.nginx_config_path, "_default.conf")
    await write_text(default_path, default_conf)
    generated_files.append(default_path)

    for host in hosts:
        # Get certificate if SSL enabled
        cert = None
        if host.ssl_enabled and host.certificate_id:
            cert_result = await db.execute(select(Certificate).where(Certificate.id == host.certificate_id))
            cert = cert_result.scalar_one_or_none()

            # Write certificate files
            if cert:
                await write_certificate_files(cert)

        # Generate config
        config = generate_server_block(host, cert)

        # Write config file
        config_path = os.path.join(settings.nginx_config_path, f"{host.id}.conf")
        await write_text(config_path, config)

        generated_files.append(config_path)

    await asyncio.to_thread(_prune_host_configs, {f"{host.id}.conf" for host in hosts})
    return generated_files


# A proxy host's own config file: <uuid>.conf. Nothing else in the directory is ever pruned
# (_default.conf, _kill_switch.conf, the kill switch's parked *.conf.disabled, …).
_HOST_CONF_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.conf$")


def _prune_host_configs(keep: set[str]) -> None:
    """Remove the config of every host that isn't enabled. Disabling a host left its file in place,
    so nginx kept serving it, with whatever the file last said, and nothing regenerated it again.
    Callers run this inside the backup / nginx -t / roll-back sequence, so a bad prune is undone."""
    try:
        names = os.listdir(settings.nginx_config_path)
    except OSError as e:
        logger.warning(f"Couldn't list {settings.nginx_config_path} to prune disabled hosts: {e}")
        return
    for name in names:
        if _HOST_CONF_RE.match(name) and name not in keep:
            try:
                os.remove(os.path.join(settings.nginx_config_path, name))
                logger.info(f"Removed the config of a host that isn't enabled: {name}")
            except OSError as e:
                logger.warning(f"Couldn't remove {name}: {e}")


async def remove_config(host_id: str) -> bool:
    """Remove proxy host configuration file"""
    return await remove_file(os.path.join(settings.nginx_config_path, f"{host_id}.conf"))


logger = logging.getLogger(__name__)

BACKUP_DIR = "/data/backups/nginx-configs"

# Held by every "write configs, nginx -t, reload (or roll back)" sequence, so two
# saves can't interleave on the shared config directory: one save's rollback must
# never restore over another save's files. The API is one uvicorn worker, so a
# process-wide lock covers it.
config_apply_lock = asyncio.Lock()
NGINX_CONTAINER = "ghostwire-proxy-nginx"
DOCKER_SOCKET = "/var/run/docker.sock"


def backup_configs() -> bool:
    """Backup all current nginx .conf files before generating new ones."""
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        # Clear old backup
        for f in glob.glob(os.path.join(BACKUP_DIR, "*.conf")):
            os.remove(f)
        # Copy current configs
        for f in glob.glob(os.path.join(settings.nginx_config_path, "*.conf")):
            shutil.copy2(f, os.path.join(BACKUP_DIR, os.path.basename(f)))
        return True
    except Exception as e:
        logger.error(f"Failed to backup nginx configs: {e}")
        return False


def restore_configs() -> bool:
    """Restore nginx .conf files from backup after a failed config test."""
    try:
        if not os.path.isdir(BACKUP_DIR):
            logger.warning("No backup directory found — cannot restore")
            return False
        # Remove the bad configs
        for f in glob.glob(os.path.join(settings.nginx_config_path, "*.conf")):
            os.remove(f)
        # Restore from backup
        for f in glob.glob(os.path.join(BACKUP_DIR, "*.conf")):
            shutil.copy2(f, os.path.join(settings.nginx_config_path, os.path.basename(f)))
        logger.info("Restored nginx configs from backup")
        return True
    except Exception as e:
        logger.error(f"Failed to restore nginx configs: {e}")
        return False


def _docker_api(request: bytes, read_timeout: float = 20.0) -> bytes:
    """Send a raw HTTP request to the Docker socket and read the whole response.

    Every caller sends `Connection: close`, so reading to EOF returns the full
    response without having to parse Content-Length or handle keep-alive.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(read_timeout)
    try:
        sock.connect(DOCKER_SOCKET)
        sock.sendall(request)
        chunks = []
        while True:
            try:
                data = sock.recv(65536)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


def _http_body(raw: bytes) -> bytes:
    """Strip HTTP headers, de-chunking the body if it came back chunked."""
    split = raw.find(b"\r\n\r\n")
    if split == -1:
        return b""
    headers, body = raw[:split].lower(), raw[split + 4 :]
    if b"transfer-encoding: chunked" not in headers:
        return body

    decoded = bytearray()
    while True:
        line_end = body.find(b"\r\n")
        if line_end == -1:
            break
        try:
            size = int(body[:line_end].split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        decoded += body[line_end + 2 : line_end + 2 + size]
        body = body[line_end + 2 + size + 2 :]
    return bytes(decoded)


def _demux_docker_stream(body: bytes) -> str:
    """Decode Docker's multiplexed exec stream (8-byte header per frame)."""
    out = []
    i = 0
    while i + 8 <= len(body):
        if body[i] not in (0, 1, 2) or body[i + 1 : i + 4] != b"\x00\x00\x00":
            # Not multiplexed (TTY mode) — the remainder is plain output.
            return body[i:].decode("utf-8", "replace")
        size = int.from_bytes(body[i + 4 : i + 8], "big")
        i += 8
        out.append(body[i : i + size].decode("utf-8", "replace"))
        i += size
    return "".join(out)


def test_nginx_config() -> tuple[bool, str]:
    """Run `nginx -t` and return (passed, nginx's own output).

    The output is the point: on failure nginx names the offending file, line
    number and directive, and that message is what gets shown to the admin.
    """
    if not os.path.exists(DOCKER_SOCKET):
        # Fallback: local nginx -t (works when running outside Docker)
        try:
            result = subprocess.run(
                ["nginx", "-t"],  # noqa: S607  nginx from PATH, only when running outside Docker
                capture_output=True,
                text=True,
                timeout=15,
            )
            output = (result.stderr or result.stdout).strip()
            return result.returncode == 0, output or "nginx -t produced no output"
        except Exception as e:
            return False, str(e)

    try:
        import json as _json

        # Create the exec instance, attached so its output can be read back.
        exec_body = _json.dumps(
            {
                "Cmd": ["nginx", "-t"],
                "AttachStdout": True,
                "AttachStderr": True,
            }
        )
        created = _http_body(
            _docker_api(
                f"POST /containers/{NGINX_CONTAINER}/exec HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Type: application/json\r\n"
                f"Connection: close\r\n"
                f"Content-Length: {len(exec_body)}\r\n\r\n"
                f"{exec_body}".encode(),
                read_timeout=10.0,
            )
        )
        exec_id = _json.loads(created or b"{}").get("Id")
        if not exec_id:
            detail = created[:200].decode("utf-8", "replace")
            return False, f"Failed to create nginx -t exec: {detail}"

        # Start it attached (Detach=False) and read the multiplexed stream to
        # completion — this blocks until nginx -t has actually finished.
        start_body = _json.dumps({"Detach": False, "Tty": False})
        started = _docker_api(
            f"POST /exec/{exec_id}/start HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Type: application/json\r\n"
            f"Connection: close\r\n"
            f"Content-Length: {len(start_body)}\r\n\r\n"
            f"{start_body}".encode()
        )
        output = _demux_docker_stream(_http_body(started)).strip()

        # The exec has exited by now, so its exit code is available.
        inspected = _http_body(
            _docker_api(
                f"GET /exec/{exec_id}/json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode(),
                read_timeout=10.0,
            )
        )
        exit_code = _json.loads(inspected or b"{}").get("ExitCode")

        if exit_code == 0:
            return True, output or "nginx config test passed"
        if exit_code is None:
            return False, f"nginx -t did not report an exit code. Output: {output}"
        return False, output or f"nginx -t failed (exit code {exit_code})"

    except Exception as e:
        return False, str(e)


def reload_nginx() -> tuple[bool, str]:
    """Reload nginx configuration via Docker socket SIGHUP"""
    docker_socket = DOCKER_SOCKET
    if not os.path.exists(docker_socket):
        return False, "Docker socket not available — mount /var/run/docker.sock in the API container"

    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(docker_socket)
        request = (
            f"POST /containers/{NGINX_CONTAINER}/kill?signal=HUP HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Length: 0\r\n\r\n"
        )
        sock.sendall(request.encode())
        response = sock.recv(4096).decode()
        sock.close()

        # Check HTTP status from Docker API
        if "204" in response[:30] or "200" in response[:30]:
            return True, "Nginx reloaded successfully"
        elif "404" in response[:30]:
            return False, f"Nginx container '{NGINX_CONTAINER}' not found"
        else:
            status_line = response.split("\r\n", 1)[0] if response else "empty response"
            return False, f"Docker API returned: {status_line}"
    except Exception as e:
        return False, str(e)
