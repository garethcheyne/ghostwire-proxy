import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, Column, DateTime, Index, Integer, String, Text

from app.core.database import Base


class FirewallConnector(Base):
    __tablename__ = "firewall_connectors"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String(255), nullable=False)
    connector_type = Column(String(20), nullable=False)  # routeros, unifi, pfsense, opnsense, cloudflare
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=True)
    username = Column(String(255), nullable=True)
    password = Column(Text, nullable=True)  # Encrypted
    api_key = Column(Text, nullable=True)  # Encrypted (for UniFi)
    site_id = Column(String(100), nullable=True)  # UniFi site
    address_list_name = Column(String(100), nullable=True)  # RouterOS address list name
    enabled = Column(Boolean, default=True, nullable=False)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
    # The banned networks (ASNs, comma-separated) this firewall last took, so the firewall-push
    # task only calls it when the list has changed. NULL: never sent. Cloudflare only.
    asn_synced = Column(Text, nullable=True)
    # Cloudflare only. The "Ghostwire Block" rule also blocks scanner probe paths (the built-in
    # list in app.core.probe_paths plus probe_paths, one per line), and Cloudflare's blocks of
    # them are read back as threat events (learn_edge_blocks; edge_events_since is how far).
    probe_block = Column(Boolean, default=True, nullable=False)
    probe_paths = Column(Text, nullable=True)
    learn_edge_blocks = Column(Boolean, default=True, nullable=False)
    edge_events_since = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))


class FirewallBlocklist(Base):
    __tablename__ = "firewall_blocklist"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    threat_actor_id = Column(String(36), nullable=True, index=True)
    ip_address = Column(String(45), nullable=False, index=True)
    connector_id = Column(String(36), nullable=True, index=True)
    pushed_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=True)  # NULL = permanent
    status = Column(String(20), default="pending")  # pending, pushed, expired, removed
    error_message = Column(Text, nullable=True)
    raw_response = Column(Text, nullable=True)  # Raw vendor API response for audit

    __table_args__ = (Index('idx_firewall_blocklist_status', 'status'),)
