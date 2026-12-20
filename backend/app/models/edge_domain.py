"""Edge defaults for a domain: what sits in front of its hosts and whether they're locked to it.

Set once for a domain (say example.com, all of it behind Cloudflare) instead of
host by host. New hosts under the domain start with these values, and "apply"
brings existing ones in line. Each host still keeps its own values, so a single
host can differ; a host belongs to the most specific domain covering all its names.
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, Column, DateTime, String

from app.core.database import Base


class EdgeDomain(Base):
    __tablename__ = "edge_domains"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    # Lower-case apex or sub-domain, e.g. example.com or lab.example.com
    domain = Column(String(255), unique=True, nullable=False, index=True)

    cdn_provider = Column(String(20), default="none", nullable=False)
    origin_lock = Column(Boolean, default=False, nullable=False)
    origin_lock_allow_lan = Column(Boolean, default=True, nullable=False)

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))
