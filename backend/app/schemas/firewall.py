from datetime import datetime

from pydantic import BaseModel, ConfigDict, field_validator

from app.core.probe_paths import BUILTIN_CONTAINS, BUILTIN_EXACT, BUILTIN_PREFIXES, validate_extra


def _clean_probe_paths(v: str | None) -> str | None:
    try:
        return validate_extra(v)
    except ValueError as e:
        raise ValueError(f"Probe paths: {e}") from e


class FirewallConnectorCreate(BaseModel):
    name: str
    connector_type: str
    host: str
    port: int | None = None
    username: str | None = None
    password: str | None = None
    api_key: str | None = None
    site_id: str | None = None
    address_list_name: str | None = None
    enabled: bool = True
    # Cloudflare only (see app.core.probe_paths)
    probe_block: bool = True
    probe_paths: str | None = None
    learn_edge_blocks: bool = True

    @field_validator('probe_paths')
    @classmethod
    def validate_probe_paths(cls, v: str | None) -> str | None:
        return _clean_probe_paths(v)

    @field_validator('connector_type')
    @classmethod
    def validate_connector_type(cls, v: str) -> str:
        valid = ('routeros', 'unifi', 'pfsense', 'opnsense', 'cloudflare')
        if v not in valid:
            raise ValueError(f'Connector type must be one of: {", ".join(valid)}')
        return v


class FirewallConnectorUpdate(BaseModel):
    name: str | None = None
    host: str | None = None
    port: int | None = None
    username: str | None = None
    password: str | None = None
    api_key: str | None = None
    site_id: str | None = None
    address_list_name: str | None = None
    enabled: bool | None = None
    probe_block: bool | None = None
    probe_paths: str | None = None
    learn_edge_blocks: bool | None = None

    @field_validator('probe_paths')
    @classmethod
    def validate_probe_paths(cls, v: str | None) -> str | None:
        return _clean_probe_paths(v)


class FirewallConnectorResponse(BaseModel):
    id: str
    name: str
    connector_type: str
    host: str
    port: int | None
    username: str | None
    site_id: str | None
    address_list_name: str | None
    enabled: bool
    probe_block: bool = True
    probe_paths: str | None = None
    learn_edge_blocks: bool = True
    edge_events_since: datetime | None = None
    last_sync_at: datetime | None
    created_at: datetime
    updated_at: datetime
    # Set by a save that changed the probe settings of a Cloudflare firewall: what updating
    # its rule did ({"success": bool, "message" or "error": str}).
    rule_result: dict | None = None

    model_config = ConfigDict(from_attributes=True)


class ProbePathsInfo(BaseModel):
    """The built-in probe paths, for the connector form."""

    contains: list[str] = list(BUILTIN_CONTAINS)
    prefixes: list[str] = list(BUILTIN_PREFIXES)
    exact: list[str] = list(BUILTIN_EXACT)


class FirewallBanStatus(BaseModel):
    """Where one banned IP stands on one firewall (router, Cloudflare WAF, ...)."""

    connector_id: str | None
    connector_name: str | None
    connector_type: str | None
    status: str
    pushed_at: datetime | None
    error_message: str | None


class FirewallBlocklistResponse(BaseModel):
    """One banned IP. The top-level fields summarise it; ``firewalls`` has each firewall's row."""

    id: str
    threat_actor_id: str | None
    ip_address: str
    connector_id: str | None
    pushed_at: datetime | None
    expires_at: datetime | None
    status: str
    error_message: str | None
    firewalls: list[FirewallBanStatus] = []

    model_config = ConfigDict(from_attributes=True)
