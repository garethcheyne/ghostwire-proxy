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

import ipaddress
import json
import logging
import re
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent_detection import AgentCapture, AgentDetection, AgentHoneytoken
from app.models.setting import Setting

logger = logging.getLogger(__name__)

# ── Settings ──────────────────────────────────────────────────────────────────────────

KEYS = {
    "agentdef_enabled": "Detect AI-agent (ARTEX-class) traffic and record it",
    "agentdef_active_deception": "Engage confirmed agents (decoy + honeytoken + tarpit) instead of only recording",
    "agentdef_adversarial_payload": (
        "For confirmed agents only: serve a labyrinth of linked decoy pages that look like a leaked "
        "config, laced with honeytokens, to keep the agent busy and catch it replaying them"
    ),
    "agentdef_tarpit_ms": "Delay added to a confirmed agent's responses, in ms (varied 0.5x to 1.5x)",
    "agentdef_suspect_score": "Score at which a client is flagged as a suspected agent",
    "agentdef_confirm_score": "Score at which a client is confirmed an agent",
    "agentdef_autoban_enabled": "Ban a detected agent automatically once it reaches the ban score",
    "agentdef_autoban_score": "Agent score at which auto-ban applies",
    "agentdef_autoban_after_minutes": (
        "Minutes to keep observing (and deceiving) a confirmed agent before banning it, so the "
        "capture is complete first. 0 bans at once"
    ),
    "agentdef_autoban_action": "What a ban does: temp_block, perm_block or firewall_ban",
    "agentdef_autoban_minutes": "How long a temp_block lasts, in minutes",
    "agentdef_allowlist": (
        "IPs and CIDR ranges never auto-banned (your own test runners), separated by commas or "
        "new lines. Private and LAN addresses are never banned anyway"
    ),
}

DEFAULTS = {
    "agentdef_enabled": False,
    "agentdef_active_deception": False,
    "agentdef_adversarial_payload": False,
    "agentdef_tarpit_ms": 1500,
    "agentdef_suspect_score": 40,
    "agentdef_confirm_score": 80,
    "agentdef_autoban_enabled": False,
    "agentdef_autoban_score": 80,
    "agentdef_autoban_after_minutes": 15,
    "agentdef_autoban_action": "temp_block",
    "agentdef_autoban_minutes": 1440,
    "agentdef_allowlist": "",
}
AUTOBAN_ACTIONS = ("temp_block", "perm_block", "firewall_ban")
REFRESH_SECONDS = 60

# Unused honeytokens older than this are dropped: the Lua only watches the newest ones,
# and an IP's set is reused for a day, so old rows only cost space.
HONEYTOKEN_RETENTION_DAYS = 30
ACTIVE_HONEYTOKEN_LIMIT = 2000


def parse_allowlist(raw: str | None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The allowlist's entries as networks (a bare IP is a /32 or /128).

    Raises ValueError naming the first entry that isn't an IP or CIDR range.
    """
    networks = []
    for part in re.split(r"[\s,;]+", raw or ""):
        if not part:
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError as e:
            raise ValueError(f"Not an IP address or CIDR range: {part}") from e
    return networks


def is_allowlisted(ip: str, raw: str | None) -> bool:
    """Whether `ip` falls in the allowlist. Unparseable input counts as allowlisted:
    never ban something we can't read."""
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return True
    try:
        networks = parse_allowlist(raw)
    except ValueError:
        return False
    return any(addr.version == net.version and addr in net for net in networks)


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
    if isinstance(default, str):
        value = str(raw).strip()
        if key == "agentdef_autoban_action" and value not in AUTOBAN_ACTIONS:
            return default
        return value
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


def _stored_value(key: str, value: Any) -> str:
    """The settings-table text for a value. Raises ValueError for a value that can't be stored."""
    default = DEFAULTS[key]
    if isinstance(default, bool):
        return "true" if value else "false"
    if isinstance(default, str):
        text = str(value or "").strip()
        if key == "agentdef_autoban_action" and text not in AUTOBAN_ACTIONS:
            raise ValueError(f"agentdef_autoban_action must be one of {', '.join(AUTOBAN_ACTIONS)}")
        if key == "agentdef_allowlist":
            # Validate, and store one entry per line in a normal form.
            text = "\n".join(str(net) for net in parse_allowlist(text))
        return text
    return str(int(value))


async def save(db: AsyncSession, changes: dict[str, Any]) -> dict[str, Any]:
    """Persist a partial update, refresh the in-memory copy, and return the public view.

    Raises ValueError (before writing anything) for an invalid value.
    """
    stored_values = {key: _stored_value(key, value) for key, value in changes.items() if key in KEYS}
    for key, stored in stored_values.items():
        row = (await db.execute(select(Setting).where(Setting.key == key))).scalar_one_or_none()
        if row:
            row.value = stored
        else:
            db.add(Setting(key=key, value=stored, description=KEYS[key]))
    await db.commit()
    return public_view(await refresh(db))


# ── Recording ───────────────────────────────────────────────────────────────────────────


def _merged_json_list(stored: str | None, new: list[str] | None) -> str | None:
    """A stored JSON list with `new` items appended (existing order kept, no repeats)."""
    try:
        items = json.loads(stored) if stored else []
    except ValueError:
        items = []
    if not isinstance(items, list):
        items = []
    for item in new or []:
        if item not in items:
            items.append(item)
    return json.dumps(items) if items else None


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

    Everything on the profile strengthens and never weakens: confirmed outranks
    suspected, the score and the counters keep their highest value, and reasons and UA
    families accumulate. (Counters and reasons used to be overwritten by each event, so a
    deception event carrying none reset a 9,000-request agent to 0 requests and left only
    "labyrinth" as its reason.)
    """
    now = datetime.now(UTC)
    reasons_json = json.dumps(reasons) if reasons else None

    # An agent's requests arrive in parallel: two "first" events for one IP both found no row
    # and both inserted, and the second failed on the unique client_ip. Create it if missing
    # (a no-op when another request just did), then lock it so the merges below take turns.
    await db.execute(
        pg_insert(AgentDetection)
        .values(client_ip=client_ip, verdict=verdict, score=0, first_seen=now)
        .on_conflict_do_nothing(index_elements=["client_ip"])
    )
    profile = (
        await db.execute(select(AgentDetection).where(AgentDetection.client_ip == client_ip).with_for_update())
    ).scalar_one()

    if verdict == "confirmed" or profile.verdict != "confirmed":
        profile.verdict = verdict
    profile.score = max(score, profile.score or 0)
    profile.reasons = _merged_json_list(profile.reasons, reasons)
    profile.ua_families = _merged_json_list(profile.ua_families, ua_families)

    if profile.verdict == "confirmed" and profile.confirmed_at is None:
        profile.confirmed_at = now
    profile.last_seen = now
    profile.request_count = max(request_count or 0, profile.request_count or 0)
    profile.status_4xx_count = max(status_4xx_count or 0, profile.status_4xx_count or 0)
    profile.distinct_paths = max(distinct_paths or 0, profile.distinct_paths or 0)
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


async def active_honeytokens(db: AsyncSession, limit: int = ACTIVE_HONEYTOKEN_LIMIT) -> list[str]:
    """The unused honeytokens the Lua watches incoming requests for, newest first.

    Newest first matters: with more rows than the limit, an unordered pick watched an
    arbitrary 2,000 and silently ignored replays of the rest.
    """
    rows = (
        (
            await db.execute(
                select(AgentHoneytoken.token)
                .where(AgentHoneytoken.used == False)
                .order_by(AgentHoneytoken.served_at.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return list(rows)


async def purge_stale_honeytokens(db: AsyncSession, days: int = HONEYTOKEN_RETENTION_DAYS) -> int:
    """Delete unused honeytokens served more than `days` ago. Replayed ones are kept:
    they are the evidence. Returns how many went."""
    cutoff = datetime.now(UTC) - timedelta(days=days)
    result = await db.execute(
        delete(AgentHoneytoken).where(AgentHoneytoken.used == False, AgentHoneytoken.served_at < cutoff)
    )
    await db.commit()
    return result.rowcount or 0


# ── Auto-ban ─────────────────────────────────────────────────────────────────────────────


async def maybe_autoban(db: AsyncSession, client_ip: str) -> str | None:
    """Ban a detected agent if auto-ban is on and it has earned it. Returns the action
    applied, or None.

    It bans when all hold: auto-ban is on; the IP is public, not on the allowlist and not
    a LAN gateway address (LAN clients reach the proxy as the router's address, so banning
    one would cut off the whole LAN); its score has reached the ban score; it has been observed for the
    observation window since it was confirmed (so deception finishes the capture first);
    and it isn't already blocked. An agent that comes back after a temporary block runs
    out is banned again on its next detection, since its window is long past.

    The ban goes through the threat system (threat_service.apply_response), so it lands
    on the same blocklist the proxy enforces on every host, sends the same push
    notification, and a firewall_ban is pushed to the firewall like any other.
    """
    cfg = get_config()
    if not cfg.get("agentdef_autoban_enabled"):
        return None

    from app.models.waf import ThreatActor
    from app.services import lan_gateway
    from app.services.firewall_service import is_bannable
    from app.services.threat_service import apply_response

    if not is_bannable(client_ip) or is_allowlisted(client_ip, cfg.get("agentdef_allowlist")):
        return None
    # A LAN gateway is the whole LAN (NAT loopback). Private gateways are already not
    # bannable above; this also covers one configured with a public address.
    if lan_gateway.is_lan_gateway(client_ip):
        return None

    profile = (
        await db.execute(select(AgentDetection).where(AgentDetection.client_ip == client_ip))
    ).scalar_one_or_none()
    if profile is None or (profile.score or 0) < int(cfg.get("agentdef_autoban_score") or 0):
        return None

    now = datetime.now(UTC)
    observed_from = profile.confirmed_at or profile.first_seen
    window = timedelta(minutes=int(cfg.get("agentdef_autoban_after_minutes") or 0))
    if observed_from is not None and now - observed_from < window:
        return None

    actor = (await db.execute(select(ThreatActor).where(ThreatActor.ip_address == client_ip))).scalar_one_or_none()
    if actor is None:
        return None
    if actor.current_status in ("perm_blocked", "firewall_banned"):
        return None
    if actor.current_status == "temp_blocked" and actor.temp_block_until and actor.temp_block_until > now:
        return None

    action = cfg.get("agentdef_autoban_action") or "temp_block"
    if action not in AUTOBAN_ACTIONS:
        action = "temp_block"
    await apply_response(db, actor, action, int(cfg.get("agentdef_autoban_minutes") or 1440))
    profile.banned_at = now
    await db.commit()
    logger.info("Auto-ban: %s %s (agent score %s)", action, client_ip, profile.score)
    return action
