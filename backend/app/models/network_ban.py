"""Banned networks: every address an autonomous system (ASN) announces, blocked at once.

An IP ban stops one scanner; the next one comes from the neighbouring address of the same
cloud. A network ban blocks the ASN itself. The proxy looks each request's ASN up in the
DB-IP ASN database (geoip_service) and answers a banned one with 403; Cloudflare firewalls
get the same list as ``ip.src.asnum in {...}`` in their "Ghostwire Block" rule. Router
firewalls don't: a big cloud announces thousands of ranges, more than their lists take.
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, Column, DateTime, String, Text

from app.core.database import Base


class NetworkBan(Base):
    __tablename__ = "network_bans"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    # The AS number without "AS" (15169 for Google). 32-bit ASNs pass 2^31, hence BigInteger.
    asn = Column(BigInteger, unique=True, nullable=False, index=True)
    # Who the network belongs to, as the ASN database or the IP lookups named it.
    name = Column(String(255), nullable=True)
    reason = Column(Text, nullable=True)
    created_by = Column(String(36), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False)
