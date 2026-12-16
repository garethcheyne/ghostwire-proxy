from datetime import datetime

from pydantic import BaseModel, ConfigDict


class SettingUpdate(BaseModel):
    value: str | None = None
    description: str | None = None


class SettingResponse(BaseModel):
    key: str
    value: str | None
    description: str | None
    # None for rows a migration seeded with raw SQL before 2026-12-17 (0023's agentdef_* keys).
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class SettingsBulkUpdate(BaseModel):
    settings: dict[str, str]  # {"key": "value", ...}
