"""Models for AI-agent detection and active deception.

The honeypot ([honeypot.py]) catches dumb scanners by path. This layer sits on top and
answers a different question: *is this request stream an autonomous AI pentest agent
(ARTEX-class) probing the proxy, rather than a human or an ordinary scanner?*

It is detection and recording only — it never executes anything on the client. When
"active deception" is enabled a confirmed agent is engaged (decoy + honeytoken + tarpit)
so it stays longer and reveals more; the record is what the operator reads afterwards.

Three tables:
  - AgentDetection   one rolling profile per client IP (verdict, score, counts, signals)
  - AgentCapture     individual captured requests from a flagged IP (full headers + body)
  - AgentHoneytoken  fake secrets served in deception responses; replay = confirmation
"""

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, Column, DateTime, Index, Integer, String, Text

from app.core.database import Base


class AgentDetection(Base):
    """A rolling per-IP profile built from the Lua detector's observations.

    Upserted on every detection event the proxy posts, so one row per client IP holds
    the strongest verdict and the running counts, while AgentCapture keeps the raw
    requests behind it.
    """

    __tablename__ = "agent_detections"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    client_ip = Column(String(45), unique=True, nullable=False, index=True)

    # suspected | confirmed — the strongest verdict reached for this IP.
    verdict = Column(String(20), nullable=False, default="suspected", index=True)
    score = Column(Integer, nullable=False, default=0)  # highest score seen
    reasons = Column(Text, nullable=True)  # JSON array of signal names that fired

    # Running counts observed within the detector's sliding window at the last event.
    request_count = Column(Integer, default=0)
    status_4xx_count = Column(Integer, default=0)
    distinct_paths = Column(Integer, default=0)
    ua_families = Column(Text, nullable=True)  # JSON array of UA tool families seen

    user_agent = Column(Text, nullable=True)  # most recent
    host = Column(String(255), nullable=True)  # most recent target host
    country_code = Column(String(5), nullable=True)
    country_name = Column(String(100), nullable=True)

    # True once the proxy actually engaged this client (decoy/honeytoken/tarpit),
    # as opposed to only recording it.
    active_deception_applied = Column(Boolean, default=False, nullable=False)
    # When it first reached "confirmed" (starts auto-ban's observation window), and when
    # auto-ban banned it (the ban itself lives on the threat actor).
    confirmed_at = Column(DateTime(timezone=True), nullable=True)
    banned_at = Column(DateTime(timezone=True), nullable=True)

    first_seen = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    last_seen = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC))
    updated_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC))


class AgentCapture(Base):
    """A single request captured from a flagged client, with full headers and a body sample.

    This is the "record such traffic so we can see IP addresses, headers etc." part. One
    row per request the detector decided was worth keeping (verdict >= suspected).
    """

    __tablename__ = "agent_captures"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    client_ip = Column(String(45), nullable=False, index=True)

    request_method = Column(String(10), nullable=True)
    request_uri = Column(Text, nullable=True)
    query_string = Column(Text, nullable=True)
    request_headers = Column(Text, nullable=True)  # JSON object of all request headers
    request_body = Column(Text, nullable=True)  # truncated POST/PUT body
    user_agent = Column(Text, nullable=True)
    host = Column(String(255), nullable=True)

    score_at_capture = Column(Integer, nullable=True)
    verdict_at_capture = Column(String(20), nullable=True)
    reasons = Column(Text, nullable=True)  # JSON array of signal names

    country_code = Column(String(5), nullable=True)
    country_name = Column(String(100), nullable=True)

    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)

    __table_args__ = (Index("idx_agent_captures_ip_timestamp", "client_ip", "timestamp"),)


class AgentHoneytoken(Base):
    """A unique fake secret planted in a deception response.

    The proxy embeds one of these in the decoy it serves a flagged agent and records it
    here. If any later request carries the same token (header, query or body), that is
    near-proof the client is an agent acting on bait, not a human browsing — the detector
    jumps it straight to 'confirmed'.
    """

    __tablename__ = "agent_honeytokens"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    token = Column(String(128), unique=True, nullable=False, index=True)
    kind = Column(String(40), nullable=True)  # aws_key, bearer, password, api_key, ...

    served_to_ip = Column(String(45), nullable=True, index=True)
    served_at = Column(DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    host = Column(String(255), nullable=True)

    used = Column(Boolean, default=False, nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), nullable=True)
    used_from_ip = Column(String(45), nullable=True)
    used_request_uri = Column(Text, nullable=True)
