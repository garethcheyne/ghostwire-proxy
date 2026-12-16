"""Admin API for the AI-agent detection layer: read the detections, captures and honeytokens.

Writes come from the proxy's Lua via /api/internal/agent-detect/* (see internal.py); the
settings live under /api/settings/agent-detection. Everything here is read-only reporting.
"""

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.agent_detection import AgentCapture, AgentDetection, AgentHoneytoken
from app.models.user import User
from app.schemas.agent_detection import (
    AgentCaptureResponse,
    AgentDetectionResponse,
    AgentDetectionStatsResponse,
    AgentHoneytokenResponse,
)
from app.services import agent_detection_service

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/detections", response_model=list[AgentDetectionResponse])
async def list_detections(
    verdict: str | None = Query(None, pattern="^(suspected|confirmed)$"),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """The per-IP agent profiles, most recently seen first."""
    query = select(AgentDetection).order_by(AgentDetection.last_seen.desc())
    if verdict:
        query = query.where(AgentDetection.verdict == verdict)
    query = query.offset(skip).limit(limit)
    return (await db.execute(query)).scalars().all()


@router.get("/captures", response_model=list[AgentCaptureResponse])
async def list_captures(
    client_ip: str | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Individual captured requests (full headers + body sample), newest first."""
    query = select(AgentCapture).order_by(AgentCapture.timestamp.desc())
    if client_ip:
        query = query.where(AgentCapture.client_ip == client_ip)
    query = query.offset(skip).limit(limit)
    return (await db.execute(query)).scalars().all()


@router.get("/honeytokens", response_model=list[AgentHoneytokenResponse])
async def list_honeytokens(
    used: bool | None = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """The planted honeytokens and which have been replayed."""
    query = select(AgentHoneytoken).order_by(AgentHoneytoken.served_at.desc())
    if used is not None:
        query = query.where(AgentHoneytoken.used == used)
    query = query.offset(skip).limit(limit)
    return (await db.execute(query)).scalars().all()


@router.get("/stats", response_model=AgentDetectionStatsResponse)
async def get_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Headline numbers for the dashboard."""
    import json

    config = agent_detection_service.get_config()
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)

    total = (await db.execute(select(func.count(AgentDetection.id)))).scalar() or 0
    confirmed = (
        await db.execute(select(func.count(AgentDetection.id)).where(AgentDetection.verdict == "confirmed"))
    ).scalar() or 0
    suspected = (
        await db.execute(select(func.count(AgentDetection.id)).where(AgentDetection.verdict == "suspected"))
    ).scalar() or 0
    today = (
        await db.execute(select(func.count(AgentDetection.id)).where(AgentDetection.last_seen >= today_start))
    ).scalar() or 0
    engaged = (
        await db.execute(select(func.count(AgentDetection.id)).where(AgentDetection.active_deception_applied == True))
    ).scalar() or 0
    tokens_served = (await db.execute(select(func.count(AgentHoneytoken.id)))).scalar() or 0
    tokens_used = (
        await db.execute(select(func.count(AgentHoneytoken.id)).where(AgentHoneytoken.used == True))
    ).scalar() or 0

    top_rows = (
        (
            await db.execute(
                select(AgentDetection).order_by(AgentDetection.score.desc(), AgentDetection.last_seen.desc()).limit(10)
            )
        )
        .scalars()
        .all()
    )
    top_agents = [
        {
            "ip": r.client_ip,
            "verdict": r.verdict,
            "score": r.score,
            "country": r.country_code,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        }
        for r in top_rows
    ]

    recent_rows = (
        (await db.execute(select(AgentCapture).order_by(AgentCapture.timestamp.desc()).limit(15))).scalars().all()
    )
    recent = [
        {
            "ip": r.client_ip,
            "verdict": r.verdict_at_capture,
            "score": r.score_at_capture,
            "host": r.host,
            "reasons": json.loads(r.reasons) if r.reasons else [],
            "timestamp": r.timestamp.isoformat() if r.timestamp else None,
        }
        for r in recent_rows
    ]

    return AgentDetectionStatsResponse(
        enabled=bool(config["agentdef_enabled"]),
        active_deception=bool(config["agentdef_active_deception"]),
        total_detections=total,
        confirmed=confirmed,
        suspected=suspected,
        detections_today=today,
        engaged=engaged,
        honeytokens_served=tokens_served,
        honeytokens_used=tokens_used,
        top_agents=top_agents,
        recent=recent,
    )
