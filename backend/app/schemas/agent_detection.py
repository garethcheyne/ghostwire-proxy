"""Pydantic schemas for AI-agent detection."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class AgentDetectionResponse(BaseModel):
    id: str
    client_ip: str
    verdict: str
    score: int
    reasons: str | None
    request_count: int
    status_4xx_count: int
    distinct_paths: int
    ua_families: str | None
    user_agent: str | None
    host: str | None
    country_code: str | None
    country_name: str | None
    active_deception_applied: bool
    confirmed_at: datetime | None = None
    banned_at: datetime | None = None
    first_seen: datetime
    last_seen: datetime

    model_config = {"from_attributes": True}


class AgentCaptureResponse(BaseModel):
    id: str
    client_ip: str
    request_method: str | None
    request_uri: str | None
    query_string: str | None
    request_headers: str | None
    request_body: str | None
    user_agent: str | None
    host: str | None
    score_at_capture: int | None
    verdict_at_capture: str | None
    reasons: str | None
    country_code: str | None
    country_name: str | None
    timestamp: datetime

    model_config = {"from_attributes": True}


class AgentHoneytokenResponse(BaseModel):
    id: str
    token: str
    kind: str | None
    served_to_ip: str | None
    served_at: datetime | None
    host: str | None
    used: bool
    used_at: datetime | None
    used_from_ip: str | None
    used_request_uri: str | None

    model_config = {"from_attributes": True}


class AgentDetectionStatsResponse(BaseModel):
    enabled: bool
    active_deception: bool
    total_detections: int
    confirmed: int
    suspected: int
    detections_today: int
    engaged: int  # how many were actively deceived
    honeytokens_served: int
    honeytokens_used: int
    top_agents: list[dict]  # [{ip, verdict, score, country, last_seen}]
    recent: list[dict]  # [{ip, verdict, score, host, reasons, timestamp}]


class AgentDetectionSettings(BaseModel):
    """The agentdef_* settings, as the Settings page reads/writes them."""

    agentdef_enabled: bool = False
    agentdef_active_deception: bool = False
    agentdef_adversarial_payload: bool = False
    agentdef_tarpit_ms: int = Field(default=1500, ge=0, le=30000)
    agentdef_suspect_score: int = Field(default=40, ge=1, le=1000)
    agentdef_confirm_score: int = Field(default=80, ge=1, le=1000)
    agentdef_autoban_enabled: bool = False
    agentdef_autoban_score: int = Field(default=80, ge=1, le=1000)
    agentdef_autoban_after_minutes: int = Field(default=15, ge=0, le=10080)
    agentdef_autoban_action: Literal["temp_block", "perm_block", "firewall_ban"] = "temp_block"
    agentdef_autoban_minutes: int = Field(default=1440, ge=1, le=525600)
    agentdef_allowlist: str = Field(default="", max_length=4000)

    @field_validator("agentdef_allowlist")
    @classmethod
    def _check_allowlist(cls, value: str) -> str:
        # Refuse a typo here rather than silently not protecting that runner.
        from app.services.agent_detection_service import parse_allowlist

        parse_allowlist(value)  # raises ValueError naming the bad entry
        return value
