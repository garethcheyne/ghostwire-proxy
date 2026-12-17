"""LAN gateway addresses (enhancement 15): traffic the router NAT-loops back to us.

LAN devices that reach a site through its public hostname go out to the WAN address and
come back in through the port forward, and the router rewrites their source address to
its own. Every such request arrives from the gateway (192.168.0.1 here). Those addresses
are kept in the `lan_gateway_ips` setting (a JSON list of IPs and CIDRs) and:

- the proxy logs their traffic but skips the WAF, rate limiting and agent detection
  (Lua reads the list from /api/internal/lan-gateways);
- dashboards leave their traffic out unless "Show internal traffic" is on: rollup rows
  carry ``internal`` (traffic_rollup_service groups by ``sql_is_internal``), raw queries
  add ``sql_not_internal``;
- they can't be blocked from the IP card (a block would cut off the whole LAN).

The setting is edited only through GET/PUT /api/settings/network. It is held in memory
here, refreshed on save and every minute (another worker's save applies within one).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.setting import Setting

logger = logging.getLogger(__name__)

KEY = "lan_gateway_ips"
DESCRIPTION = "LAN gateway addresses: NAT-loopback traffic, logged as internal"
MAX_ENTRIES = 16
REFRESH_SECONDS = 60
# The suggestion query (most requests from a private address in the last hour) gives up after this.
SUGGESTION_TIMEOUT_MS = 2_000

# Docker bridge networks: never a LAN gateway (it's our own containers).
_DOCKER = ipaddress.ip_network("172.16.0.0/12")
_PRIVATE = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


class LanGatewayError(ValueError):
    """A value that can't be saved; the message is shown to the admin."""


def is_lan_gateway_key(key: str) -> bool:
    return key == KEY


# --- Parsing ---------------------------------------------------------------------------------------


def _normalise(entry: Any) -> str:
    """One entry as stored: a bare address ("192.168.0.1") or a network ("10.0.0.0/30")."""
    if not isinstance(entry, str) or not entry.strip():
        raise LanGatewayError(f"{entry!r} isn't an IP address or CIDR range.")
    value = entry.strip()
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise LanGatewayError(f"{value!r} isn't an IP address or CIDR range.") from None
    if network.num_addresses == 1:
        return str(network.network_address)
    return str(network)


def validate(entries: Any) -> list[str]:
    """Normalised, de-duplicated (order kept). Raises LanGatewayError with a readable message."""
    if not isinstance(entries, list):
        raise LanGatewayError("The LAN gateway list must be a list of IP addresses or CIDR ranges.")
    out: list[str] = []
    for entry in entries:
        value = _normalise(entry)
        if value not in out:
            out.append(value)
    if len(out) > MAX_ENTRIES:
        raise LanGatewayError(f"At most {MAX_ENTRIES} LAN gateway addresses can be set.")
    return out


def parse_stored(raw: str | None) -> list[str]:
    """The stored JSON, leniently: bad entries are skipped (a hand-edited row can't break the proxy)."""
    if not raw:
        return []
    try:
        entries = json.loads(raw)
    except (TypeError, ValueError):
        logger.warning("lan_gateway_ips isn't valid JSON; treating it as empty")
        return []
    if not isinstance(entries, list):
        return []
    out: list[str] = []
    for entry in entries:
        try:
            value = _normalise(entry)
        except LanGatewayError:
            logger.warning("lan_gateway_ips: skipping unparseable entry %r", entry)
            continue
        if value not in out:
            out.append(value)
    return out[:MAX_ENTRIES]


def split(entries: list[str]) -> tuple[list[str], list[str]]:
    """(single addresses, CIDR ranges)."""
    return [e for e in entries if "/" not in e], [e for e in entries if "/" in e]


# --- In memory -------------------------------------------------------------------------------------

_lock = threading.Lock()
_current: tuple[str, ...] = ()
_networks: tuple = ()


def _set_current(entries: list[str]) -> None:
    global _current, _networks
    nets = tuple(ipaddress.ip_network(e, strict=False) for e in entries)
    with _lock:
        _current, _networks = tuple(entries), nets


def get_list() -> list[str]:
    """The LAN gateway addresses as held in memory (refreshed every minute)."""
    with _lock:
        return list(_current)


def is_lan_gateway(ip: str | None) -> bool:
    if not ip:
        return False
    with _lock:
        nets = _networks
    if not nets:
        return False
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return any(address.version == n.version and address in n for n in nets)


async def load(db: AsyncSession) -> list[str]:
    """The stored list, read from the database (not the in-memory copy)."""
    raw = (await db.execute(select(Setting.value).where(Setting.key == KEY))).scalar_one_or_none()
    return parse_stored(raw)


async def refresh(db: AsyncSession | None = None) -> list[str]:
    """Reload the list into memory. Never raises (a failed read keeps the last value)."""
    try:
        if db is not None:
            _set_current(await load(db))
        else:
            from app.core.database import AsyncSessionLocal
            from app.core.ghostwire_telemetry import suppress_instrumentation

            with suppress_instrumentation():
                async with AsyncSessionLocal() as session:
                    _set_current(await load(session))
    except Exception as error:
        logger.warning("Couldn't read the LAN gateway setting: %s", error)
    return get_list()


async def save(db: AsyncSession, entries: Any) -> list[str]:
    """Validate and store the list (commits), and refresh the in-memory copy."""
    values = validate(entries)
    setting = (await db.execute(select(Setting).where(Setting.key == KEY))).scalar_one_or_none()
    if setting is None:
        db.add(Setting(key=KEY, value=json.dumps(values), description=DESCRIPTION))
    else:
        setting.value = json.dumps(values)
    await db.commit()
    _set_current(values)
    return values


# --- Suggestion ------------------------------------------------------------------------------------


def _suggestable(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if address.version == 4 and address in _DOCKER:
        return False
    return any(address.version == n.version and address in n for n in _PRIVATE)


async def suggest(db: AsyncSession, exclude: list[str], *, now: datetime | None = None) -> dict | None:
    """The private, non-Docker client address with the most requests in the last hour (not
    already in ``exclude``), as {"ip", "requests"}; None when there is none or it took too long.

    A heuristic: the API container can't see the VM's default gateway, so the admin confirms it.
    """
    now = now or datetime.now(UTC)
    # Its own transaction, so the statement timeout (SET LOCAL) ends with it.
    await db.commit()
    try:
        await db.execute(text(f"SET LOCAL statement_timeout = {int(SUGGESTION_TIMEOUT_MS)}"))
        rows = (
            await db.execute(
                text(
                    "SELECT client_ip, count(*) AS n FROM traffic_logs "
                    # 172.16.0.0/12 (the only private 172.x range) is Docker's: left out.
                    "WHERE timestamp >= :since AND ("
                    "client_ip LIKE '10.%' OR client_ip LIKE '192.168.%' "
                    "OR lower(client_ip) LIKE 'fc%' OR lower(client_ip) LIKE 'fd%') "
                    "GROUP BY client_ip ORDER BY n DESC LIMIT 20"
                ),
                {"since": now - timedelta(hours=1)},
            )
        ).all()
        await db.commit()
    except Exception as error:
        await db.rollback()
        logger.info("LAN gateway suggestion skipped: %s", error)
        return None
    for ip, n in rows:
        if _suggestable(ip) and not covers(exclude, ip):
            return {"ip": ip, "requests": int(n)}
    return None


def covers(entries: list[str], ip: str) -> bool:
    """Whether ``ip`` is one of ``entries`` or inside one of its ranges."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in entries:
        network = ipaddress.ip_network(entry, strict=False)
        if network.version == address.version and address in network:
            return True
    return False


# --- SQL -------------------------------------------------------------------------------------------

# A client_ip that doesn't parse as an address (it shouldn't happen) is never internal,
# and never fails the statement: pg_input_is_valid (Postgres 16) guards the cast.
_INET = "(CASE WHEN pg_input_is_valid({col}, 'inet') THEN CAST({col} AS inet) END)"


def sql_is_internal(entries: list[str], add: Callable[[Any], str], col: str = "client_ip") -> str:
    """A boolean SQL expression: the row's client is a LAN gateway. ``add`` binds a value and
    returns its placeholder (":p3"). "FALSE" when the list is empty."""
    ips, cidrs = split(entries)
    parts = []
    if ips:
        parts.append(f"{col} = ANY(CAST({add(ips)} AS text[]))")
    if cidrs:
        inet = _INET.format(col=col)
        parts.append(f"coalesce({inet} <<= ANY(CAST(CAST({add(cidrs)} AS text[]) AS cidr[])), false)")
    if not parts:
        return "FALSE"
    return "(" + " OR ".join(parts) + ")"


def sql_not_internal(entries: list[str], add: Callable[[Any], str], col: str = "client_ip") -> str | None:
    """A predicate leaving LAN gateway traffic out, or None when there is nothing to leave out."""
    if not entries:
        return None
    return f"NOT {sql_is_internal(entries, add, col)}"


def dict_adder(params: dict, prefix: str = "gw") -> Callable[[Any], str]:
    """An ``add`` for sql_is_internal that binds into a plain params dict."""

    def add(value: Any) -> str:
        name = f"{prefix}{len([k for k in params if k.startswith(prefix)])}"
        params[name] = value
        return f":{name}"

    return add


def raw_filter(params: dict, include_internal: bool, col: str = "client_ip") -> str:
    """ " AND <predicate>" for hand-written raw SQL (binds into ``params``), or "" when nothing
    needs leaving out."""
    if include_internal:
        return ""
    predicate = sql_not_internal(get_list(), dict_adder(params), col)
    return f" AND {predicate}" if predicate else ""


def exclusion_clause(include_internal: bool, col: str = "client_ip"):
    """The same predicate as a SQLAlchemy clause for ORM queries, or None."""
    if include_internal:
        return None
    params: dict = {}
    predicate = sql_not_internal(get_list(), dict_adder(params), col)
    if predicate is None:
        return None
    return text(predicate).bindparams(**params)
