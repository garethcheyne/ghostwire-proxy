import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.core.database import Base


class ProxyHostGroup(Base):
    """A named heading on the Hosts page that hosts can be filed under.

    Purely for organising the list: groups have no effect on nginx. Deleting a
    group leaves its hosts in place, ungrouped (the FK is ON DELETE SET NULL).
    """

    __tablename__ = "proxy_host_groups"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(100), nullable=False, unique=True)
    # Position of the group on the page, low first.
    sort_order = Column(Integer, default=0, server_default="0", nullable=False)

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))


class ProxyHost(Base):
    __tablename__ = "proxy_hosts"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))

    # Domain configuration
    domain_names = Column(JSON, nullable=False)  # List of domain names

    # Default upstream configuration (used for "/" location)
    forward_scheme = Column(String(10), default="http", nullable=False)  # http, https
    forward_host = Column(String(255), nullable=False)
    forward_port = Column(Integer, nullable=False)

    # SSL configuration
    ssl_enabled = Column(Boolean, default=False, nullable=False)
    ssl_force = Column(Boolean, default=False, nullable=False)
    certificate_id = Column(String(36), ForeignKey("certificates.id", ondelete="SET NULL"), nullable=True)

    # Features
    http2_support = Column(Boolean, default=True, nullable=False)
    hsts_enabled = Column(Boolean, default=False, nullable=False)
    hsts_subdomains = Column(Boolean, default=False, nullable=False)
    websockets_support = Column(Boolean, default=True, nullable=False)
    block_exploits = Column(Boolean, default=True, nullable=False)

    # Access control
    access_list_id = Column(String(36), ForeignKey("access_lists.id", ondelete="SET NULL"), nullable=True)
    auth_wall_id = Column(String(36), ForeignKey("auth_walls.id", ondelete="SET NULL"), nullable=True)

    # Location-level advanced config (inside default location block)
    advanced_config = Column(Text, nullable=True)

    # Server-level advanced config (outside location blocks, in server block)
    server_advanced_config = Column(Text, nullable=True)

    # Server-level settings
    client_max_body_size = Column(String(20), default="100m", nullable=False)
    proxy_buffering = Column(Boolean, default=True, nullable=False)
    proxy_buffer_size = Column(String(20), default="4k", nullable=False)
    proxy_buffers = Column(String(20), default="8 4k", nullable=False)

    # Timeouts for the default ("/") location
    proxy_connect_timeout = Column(Integer, default=60, nullable=False)
    proxy_send_timeout = Column(Integer, default=60, nullable=False)
    proxy_read_timeout = Column(Integer, default=60, nullable=False)

    # Caching configuration
    cache_enabled = Column(Boolean, default=False, nullable=False)
    cache_valid = Column(String(100), nullable=True)  # e.g., "200 302 10m"
    cache_bypass = Column(String(255), nullable=True)  # e.g., "$http_cache_control"

    # Rate limiting configuration
    rate_limit_enabled = Column(Boolean, default=False, nullable=False)
    rate_limit_requests = Column(Integer, default=100, nullable=False)  # requests per period
    rate_limit_period = Column(String(10), default="1s", nullable=False)  # 1s, 1m, etc.
    rate_limit_burst = Column(Integer, default=50, nullable=False)

    # Custom error pages
    custom_error_pages = Column(JSON, nullable=True)  # {"404": "/custom_404.html", "500": "/error.html"}

    # Honeypot traps
    honeypot_enabled = Column(Boolean, default=False, nullable=False)

    # Traffic logging
    traffic_logging_enabled = Column(Boolean, default=False, nullable=False)

    # Which CDN/WAF sits in front of this host, if any. Decides which header
    # nginx's real_ip module reads to recover the true visitor IP.
    # none, cloudflare, imperva, generic (app.core.edge_providers)
    cdn_provider = Column(String(20), default="none", nullable=False)

    # Origin lock: refuse every connection that doesn't come from cdn_provider's
    # edge, so nobody can reach the host by going straight to the server's IP.
    # Refused requests are recorded as threat events. allow_lan keeps the local
    # network (and Docker) able to connect directly.
    origin_lock = Column(Boolean, default=False, nullable=False)
    origin_lock_allow_lan = Column(Boolean, default=True, nullable=False)

    # Upstream health monitoring
    health_check_enabled = Column(Boolean, default=True, nullable=False)
    health_status = Column(String(20), default="unknown", nullable=False)  # unknown, up, down
    health_checked_at = Column(DateTime(timezone=True), nullable=True)
    health_error = Column(Text, nullable=True)

    # Load balancing (only used when the host has upstream servers; with none,
    # "/" proxies straight to forward_host:forward_port as it always has).
    # round_robin, least_conn, ip_hash, hash_uri, random_two
    lb_method = Column(String(20), default="round_robin", nullable=False)
    # Idle keepalive connections each worker keeps open to the upstream group;
    # 0 turns upstream keepalive off.
    upstream_keepalive = Column(Integer, default=32, nullable=False)
    # How the health loop probes each upstream server: http (GET the path below)
    # or tcp (connect only).
    health_check_type = Column(String(10), default="http", nullable=False)
    health_check_path = Column(String(255), default="/", nullable=False)
    health_check_timeout = Column(Integer, default=5, nullable=False)  # seconds
    # When on, a server the health loop finds down is taken out of the group
    # (rendered `down`) until it answers again. Off by default: nginx's own
    # passive max_fails/fail_timeout already route around failing servers.
    lb_auto_down = Column(Boolean, default=False, nullable=False)

    # Status
    enabled = Column(Boolean, default=True, nullable=False)

    # Hosts-page layout only (never reaches nginx): the group the host is shown
    # under (NULL = Ungrouped) and its position within that group, low first.
    group_id = Column(String(36), ForeignKey("proxy_host_groups.id", ondelete="SET NULL"), nullable=True, index=True)
    sort_order = Column(Integer, default=0, server_default="0", nullable=False)

    # Timestamps
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))

    # Relationships
    certificate = relationship("Certificate", back_populates="proxy_hosts")
    access_list = relationship("AccessList", back_populates="proxy_hosts")
    auth_wall = relationship("AuthWall", back_populates="proxy_hosts")
    upstream_servers = relationship(
        "UpstreamServer",
        back_populates="proxy_host",
        cascade="all, delete-orphan",
        # Stable order, so the generated upstream block doesn't shuffle between renders
        order_by="[UpstreamServer.created_at, UpstreamServer.port]",
    )
    locations = relationship(
        "ProxyLocation",
        back_populates="proxy_host",
        cascade="all, delete-orphan",
        order_by="desc(ProxyLocation.priority)",
    )
    traffic_logs = relationship("TrafficLog", back_populates="proxy_host", cascade="all, delete-orphan")


class UpstreamServer(Base):
    __tablename__ = "upstream_servers"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    proxy_host_id = Column(String(36), ForeignKey("proxy_hosts.id", ondelete="CASCADE"), nullable=False, index=True)

    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False)
    weight = Column(Integer, default=1, nullable=False)
    max_fails = Column(Integer, default=3, nullable=False)
    fail_timeout = Column(Integer, default=30, nullable=False)  # seconds
    # Only receives traffic when every primary server is unavailable.
    backup = Column(Boolean, default=False, nullable=False)
    # Maintenance: kept in the group (so ip_hash/hash keep their mapping) but
    # sent no traffic.
    down = Column(Boolean, default=False, nullable=False)
    # Cap on simultaneous connections to this server (None = unlimited).
    max_conns = Column(Integer, nullable=True)

    enabled = Column(Boolean, default=True, nullable=False)

    # Health, written by the background health loop
    last_check_at = Column(DateTime(timezone=True), nullable=True)
    last_status = Column(String(20), default="unknown", nullable=False)  # unknown, up, down
    last_error = Column(Text, nullable=True)
    last_latency_ms = Column(Integer, nullable=True)
    # Set by the health loop when the host has lb_auto_down on; never by a person.
    auto_down = Column(Boolean, default=False, nullable=False)
    # What the per-server alerts last announced: up, down, or host (the
    # whole-host down alert covered it). NULL until the server is first seen up.
    alert_status = Column(String(10), nullable=True)
    # When the last per-server down alert went out (flap protection).
    alert_down_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))

    # Relationships
    proxy_host = relationship("ProxyHost", back_populates="upstream_servers")


class UpstreamServerEvent(Base):
    """A backend server going down or coming back, as the health loop saw it.

    Kept short (the newest few per host) for the Backends history list. The
    server is stored by address as well as id so the history still reads after
    a server is removed.
    """

    __tablename__ = "upstream_server_events"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    proxy_host_id = Column(String(36), ForeignKey("proxy_hosts.id", ondelete="CASCADE"), nullable=False, index=True)
    upstream_server_id = Column(String(36), nullable=True)
    server = Column(String(300), nullable=False)  # host:port
    event = Column(String(20), nullable=False)  # down, recovered
    # What happened to the alert: sent, held (flap protection), grouped (the
    # whole-host alert covered it)
    alert = Column(String(20), nullable=False)
    error = Column(Text, nullable=True)
    latency_ms = Column(Integer, nullable=True)
    healthy = Column(Integer, nullable=True)
    total = Column(Integer, nullable=True)
    auto_down = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)


class ProxyLocation(Base):
    """Custom location blocks for a proxy host with different backends per path"""

    __tablename__ = "proxy_locations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    proxy_host_id = Column(String(36), ForeignKey("proxy_hosts.id", ondelete="CASCADE"), nullable=False, index=True)

    # Location matching
    path = Column(String(255), nullable=False)  # e.g., "/api", "/static", "~ \.php$"
    match_type = Column(String(20), default="prefix", nullable=False)  # prefix, exact, regex, regex_case_insensitive
    priority = Column(Integer, default=0, nullable=False)  # Higher = processed first

    # Backend target
    forward_scheme = Column(String(10), default="http", nullable=False)
    forward_host = Column(String(255), nullable=False)
    forward_port = Column(Integer, nullable=False)

    # Location-specific settings
    websockets_support = Column(Boolean, default=False, nullable=False)

    # Caching
    cache_enabled = Column(Boolean, default=False, nullable=False)
    cache_valid = Column(String(100), nullable=True)  # e.g., "200 302 10m", "any 1h"
    cache_bypass = Column(String(255), nullable=True)  # e.g., "$http_cache_control"

    # Rate limiting
    rate_limit_enabled = Column(Boolean, default=False, nullable=False)
    rate_limit_requests = Column(Integer, default=100, nullable=False)  # requests per period
    rate_limit_period = Column(String(10), default="1s", nullable=False)  # 1s, 1m, etc.
    rate_limit_burst = Column(Integer, default=50, nullable=False)

    # Custom headers
    custom_headers = Column(JSON, nullable=True)  # {"X-Custom": "value", ...}
    proxy_headers = Column(JSON, nullable=True)  # Override proxy_set_header
    hide_headers = Column(JSON, nullable=True)  # Headers to remove from upstream response

    # Timeouts
    proxy_connect_timeout = Column(Integer, default=60, nullable=False)
    proxy_send_timeout = Column(Integer, default=60, nullable=False)
    proxy_read_timeout = Column(Integer, default=60, nullable=False)

    # Custom nginx directives for this location
    advanced_config = Column(Text, nullable=True)

    enabled = Column(Boolean, default=True, nullable=False)

    # Timestamps
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))

    # Relationships
    proxy_host = relationship("ProxyHost", back_populates="locations")
