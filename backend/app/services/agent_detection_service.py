"""AI-agent detection: settings, scoring, and recording.

This is the backend half of the agent-detection layer. The proxy's Lua
([proxy/lua/agent_detect.lua]) does the per-request scoring against a sliding window in a
shared dict and posts here; this module stores the settings the Lua pulls, records what
it posts, and keeps the honeytoken ledger.

Settings live in the `settings` table under `agentdef_*` keys (admin-edited on the
Settings page), loaded into memory like the analytics config so the Lua config endpoint
is cheap to serve. The feature is OFF by default.

SCORING: `score_signals()` is the reference implementation. The Lua detector ports the
same weights and thresholds — if you change one, change the other, and the matching test
(tests/test_agent_detection.py and proxy/lua/tests/) will tell you if they drift.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_detection import AgentCapture, AgentDetection, AgentHoneytoken
from app.models.setting import Setting

logger = logging.getLogger(__name__)

# ── Settings ──────────────────────────────────────────────────────────────────────────

KEYS = {
    "agentdef_enabled": "Detect AI-agent (ARTEX-class) traffic and record it",
    "agentdef_active_deception": "Engage confirmed agents (decoy + honeytoken + tarpit) instead of only recording",
    "agentdef_adversarial_payload": (
        "For confirmed agents only: serve a labyrinth of linked decoy pages laced with prompt-injection "
        "tripwires and honeytokens, to waste the agent and flag it when it obeys"
    ),
    "agentdef_tarpit_ms": "Delay added to a confirmed agent's responses, in ms",
    "agentdef_suspect_score": "Score at which a client is flagged as a suspected agent",
    "agentdef_confirm_score": "Score at which a client is confirmed an agent",
}

DEFAULTS = {
    "agentdef_enabled": False,
    "agentdef_active_deception": False,
    "agentdef_adversarial_payload": False,
    "agentdef_tarpit_ms": 1500,
    "agentdef_suspect_score": 40,
    "agentdef_confirm_score": 80,
}
REFRESH_SECONDS = 60


def is_agentdef_key(key: str) -> bool:
    return key in KEYS


# ── Signal weights (mirror these in proxy/lua/agent_detect.lua) ─────────────────────────
#
# Weights are tuned so that spoofable self-labels (UA strings, intent IDs) corroborate but
# do not confirm on their own — the research is clear these change between ARTEX releases
# and are trivially forged. A replayed honeytoken, which a human browsing never produces,
# confirms by itself. Behavioural signals (burst 4xx, tool-family diversity, machine
# tempo, the swagger clean-mapping tell) are the durable backbone.

WEIGHTS = {
    "honeytoken": 100,  # replayed planted secret — near-proof, confirms alone
    "ua_framework": 45,  # UA matched a known agent string (artex/norma/framework default)
    "intent_id": 45,  # ARTEX intent-id artifact in UA or path (i<4-7 digits>, artex-/pentest-i)
    "high_4xx": 30,  # many distinct paths + many 4xx in the window (enumeration burst)
    "ua_diversity": 30,  # >=3 UA tool families across many requests (planner+workers)
    "machine_tempo": 20,  # machine-speed cadence, near-zero jitter
    "swagger_probe": 25,  # /swagger openapi fetch immediately followed by a random 404
}


def score_signals(signals: dict[str, bool]) -> tuple[int, list[str]]:
    """Reference scorer. Given which signals fired, return (score, reasons).

    `signals` keys are the WEIGHTS keys; truthy values count. Returns the summed score
    and the list of signal names that contributed, strongest first, for the UI.
    """
    fired = [(name, WEIGHTS[name]) for name in WEIGHTS if signals.get(name)]
    fired.sort(key=lambda nw: nw[1], reverse=True)
    score = sum(w for _, w in fired)
    return score, [name for name, _ in fired]


def verdict_for(score: int, suspect_score: int, confirm_score: int) -> str | None:
    """None (ignore), 'suspected' or 'confirmed' for a score against the thresholds."""
    if score >= confirm_score:
        return "confirmed"
    if score >= suspect_score:
        return "suspected"
    return None


# ── In-memory config the Lua endpoint serves ───────────────────────────────────────────

_lock = threading.Lock()
_current: dict[str, Any] = dict(DEFAULTS)


def _coerce(key: str, raw: str | None) -> Any:
    default = DEFAULTS[key]
    if raw is None:
        return default
    if isinstance(default, bool):
        return str(raw).strip().lower() in ("true", "1", "yes", "on")
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return default


async def load(db: AsyncSession) -> dict[str, Any]:
    """Read the stored settings, filling in defaults for anything unset."""
    rows = (await db.execute(select(Setting).where(Setting.key.in_(list(KEYS))))).scalars().all()
    stored = {r.key: r.value for r in rows}
    return {key: _coerce(key, stored.get(key)) for key in KEYS}


def _set_current(values: dict[str, Any]) -> None:
    with _lock:
        _current.clear()
        _current.update(values)


def get_config() -> dict[str, Any]:
    """The plain in-memory getter. Loaded at startup, after every save, and every minute."""
    with _lock:
        return dict(_current)


async def refresh(db: AsyncSession | None = None) -> dict[str, Any]:
    """Reload the in-memory config. Opens its own session when called without one
    (the periodic background loop), so another worker's save or a restore applies."""
    if db is not None:
        values = await load(db)
    else:
        from app.core.database import AsyncSessionLocal

        async with AsyncSessionLocal() as session:
            values = await load(session)
    _set_current(values)
    return values


def public_view(values: dict[str, Any]) -> dict[str, Any]:
    """Shape for the Settings API (no secrets here, so it is just the values)."""
    return dict(values)


async def save(db: AsyncSession, changes: dict[str, Any]) -> dict[str, Any]:
    """Persist a partial update, refresh the in-memory copy, and return the public view."""
    for key, value in changes.items():
        if key not in KEYS:
            continue
        stored = ("true" if value else "false") if isinstance(DEFAULTS[key], bool) else str(int(value))
        row = (await db.execute(select(Setting).where(Setting.key == key))).scalar_one_or_none()
        if row:
            row.value = stored
        else:
            db.add(Setting(key=key, value=stored, description=KEYS[key]))
    await db.commit()
    return public_view(await refresh(db))


# ── Recording ───────────────────────────────────────────────────────────────────────────


async def record_detection(
    db: AsyncSession,
    *,
    client_ip: str,
    verdict: str,
    score: int,
    reasons: list[str],
    request_count: int = 0,
    status_4xx_count: int = 0,
    distinct_paths: int = 0,
    ua_families: list[str] | None = None,
    request_method: str | None = None,
    request_uri: str | None = None,
    query_string: str | None = None,
    request_headers: dict | None = None,
    request_body: str | None = None,
    user_agent: str | None = None,
    host: str | None = None,
    country_code: str | None = None,
    country_name: str | None = None,
    active_deception_applied: bool = False,
) -> AgentDetection:
    """Upsert the per-IP profile and append a full capture of this request.

    `verdict` strengthens but never weakens the stored one, and `score` keeps the max.
    """
    now = datetime.now(UTC)
    reasons_json = json.dumps(reasons) if reasons else None
    families_json = json.dumps(ua_families) if ua_families else None

    profile = (
        await db.execute(select(AgentDetection).where(AgentDetection.client_ip == client_ip))
    ).scalar_one_or_none()

    if profile is None:
        profile = AgentDetection(
            client_ip=client_ip,
            verdict=verdict,
            score=score,
            reasons=reasons_json,
            first_seen=now,
        )
        db.add(profile)
    else:
        # Strengthen only: confirmed outranks suspected.
        if verdict == "confirmed" or profile.verdict != "confirmed":
            profile.verdict = verdict
        if score > (profile.score or 0):
            profile.score = score
            profile.reasons = reasons_json

    profile.last_seen = now
    profile.request_count = request_count
    profile.status_4xx_count = status_4xx_count
    profile.distinct_paths = distinct_paths
    if families_json:
        profile.ua_families = families_json
    if user_agent:
        profile.user_agent = user_agent
    if host:
        profile.host = host
    if country_code:
        profile.country_code = country_code
        profile.country_name = country_name
    if active_deception_applied:
        profile.active_deception_applied = True

    db.add(
        AgentCapture(
            client_ip=client_ip,
            request_method=request_method,
            request_uri=request_uri,
            query_string=query_string,
            request_headers=json.dumps(request_headers) if request_headers else None,
            request_body=request_body[:4000] if request_body else None,
            user_agent=user_agent,
            host=host,
            score_at_capture=score,
            verdict_at_capture=verdict,
            reasons=reasons_json,
            country_code=country_code,
            country_name=country_name,
            timestamp=now,
        )
    )

    await db.commit()
    await db.refresh(profile)
    return profile


async def register_honeytokens(
    db: AsyncSession,
    *,
    tokens: list[dict[str, str]],
    served_to_ip: str | None = None,
    host: str | None = None,
) -> int:
    """Record honeytokens the proxy embedded in a deception response.

    Each entry is {"token": ..., "kind": ...}. Existing tokens are left as-is. Returns
    the number newly recorded.
    """
    added = 0
    for entry in tokens:
        token = (entry.get("token") or "").strip()
        if not token:
            continue
        exists = (await db.execute(select(AgentHoneytoken).where(AgentHoneytoken.token == token))).scalar_one_or_none()
        if exists:
            continue
        db.add(
            AgentHoneytoken(
                token=token,
                kind=entry.get("kind"),
                served_to_ip=served_to_ip,
                host=host,
            )
        )
        added += 1
    if added:
        await db.commit()
    return added


async def mark_honeytoken_used(
    db: AsyncSession,
    *,
    token: str,
    used_from_ip: str | None = None,
    used_request_uri: str | None = None,
) -> AgentHoneytoken | None:
    """Flag a honeytoken as replayed. Returns the token row, or None if unknown."""
    row = (await db.execute(select(AgentHoneytoken).where(AgentHoneytoken.token == token))).scalar_one_or_none()
    if row is None:
        return None
    if not row.used:
        row.used = True
        row.used_at = datetime.now(UTC)
        row.used_from_ip = used_from_ip
        row.used_request_uri = used_request_uri
        await db.commit()
    return row


async def active_honeytokens(db: AsyncSession, limit: int = 2000) -> list[str]:
    """The set of unused honeytokens the Lua watches incoming requests for."""
    rows = (
        (await db.execute(select(AgentHoneytoken.token).where(AgentHoneytoken.used == False).limit(limit)))
        .scalars()
        .all()
    )
    return list(rows)
