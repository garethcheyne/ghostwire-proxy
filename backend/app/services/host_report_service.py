"""Full per-host traffic report.

The analytics dashboard answers "how is the fleet doing". This answers "what
happened on *this* site" — the report you would hand to whoever owns the domain:
what they serve, who asked for it, from where, on what, and who attacked it.

Three data sources, deliberately:

- `traffic_rollup_hourly` / `traffic_rollup_method_hourly` (through
  app.services.traffic_query) for request counts, status codes, bytes, bots,
  latency and the time series. Latency percentiles are estimates from the
  rollup's latency histogram (see traffic_query.percentile), and leave out
  long-lived websocket/SSE responses.
- `traffic_logs` for anything needing request detail (paths, user agents,
  referrers, distinct visitors). Retention prunes these, so this half only ever
  covers the retention window. These queries take one of a few shared slots
  (RAW_CONCURRENCY) and run under a statement timeout; a section whose query
  times out comes back empty with ``"degraded": true`` instead of failing.
- `analytics_daily` / `analytics_geo` rollups for lifetime and long-range
  figures, which survive pruning. That is why "lifetime requests" can be far
  larger than anything the log-derived sections can see.

Both are labelled as such in the response so the UI never implies the detail
sections cover the lifetime span.
"""

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, case, distinct, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import AsyncSessionLocal
from app.models.analytics import AnalyticsDaily, AnalyticsGeo
from app.models.proxy_host import ProxyHost
from app.models.waf import ThreatEvent
from app.services import lan_gateway
from app.services import traffic_query as tq
from app.services.client_classifier import classify_bot, parse_browser, parse_device_type, parse_os

logger = logging.getLogger(__name__)

PERIODS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "90d": timedelta(days=90),
    "365d": timedelta(days=365),
}

# How many rows each "top N" section returns. Enough to be useful in a report,
# small enough that the payload stays sane.
TOP_N = 25

# Sampling ceiling for the user-agent sections. Browser/OS/device have to be
# derived in Python (the UA string is unparseable in SQL), so a host with
# millions of rows would otherwise stream the lot. We take the most recent
# SAMPLE_LIMIT rows and report the sample size alongside, rather than quietly
# presenting a partial count as a total.
SAMPLE_LIMIT = 5_000

# Raw traffic_logs queries from all reports in this process share this many
# slots, so a 30-day report (or several at once) can't take every database CPU.
RAW_CONCURRENCY = 3
# And none of them runs longer than this.
RAW_STATEMENT_TIMEOUT_MS = 20_000

# One semaphore per event loop (the API has one; the test suite makes one per test).
_raw_slots: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None


def _slots() -> asyncio.Semaphore:
    global _raw_slots
    loop = asyncio.get_running_loop()
    if _raw_slots is None or _raw_slots[0] is not loop:
        _raw_slots = (loop, asyncio.Semaphore(RAW_CONCURRENCY))
    return _raw_slots[1]


@asynccontextmanager
async def _raw_session() -> AsyncIterator[AsyncSession]:
    """A session for raw traffic_logs queries: holds a slot, statement timeout set."""
    async with _slots(), AsyncSessionLocal() as s:
        await s.execute(text(f"SET LOCAL statement_timeout = {int(RAW_STATEMENT_TIMEOUT_MS)}"))
        yield s


def _is_timeout(exc: BaseException) -> bool:
    """True when ``exc`` is Postgres cancelling a statement (statement_timeout)."""
    seen: set[int] = set()
    e: BaseException | None = exc
    while e is not None and id(e) not in seen:
        seen.add(id(e))
        if getattr(e, "sqlstate", None) == "57014" or getattr(e, "pgcode", None) == "57014":
            return True
        if "statement timeout" in str(e):
            return True
        e = getattr(e, "orig", None) or e.__cause__
    return False


async def _degradable(name: str, run: Callable[[], Awaitable[dict]], empty: Callable[[], dict]) -> dict:
    """Run a raw section; if its query times out, return ``empty()`` flagged as degraded."""
    try:
        return await run()
    except Exception as exc:
        if not _is_timeout(exc):
            raise
        logger.warning("Host report section %r timed out; returning it empty", name)
        out = empty()
        out["degraded"] = True
        out["degraded_reason"] = "timeout"
        return out


def _percent(part: int, whole: int) -> float:
    return round(part / whole * 100, 2) if whole else 0.0


def _f(value, places: int = 1) -> float | None:
    """Coerce a SQL aggregate to a plain rounded float.

    Postgres returns Decimal for avg()/percentile_cont(). Decimal is not JSON
    serialisable, and this report is cached as JSON — so leaving one in the
    payload fails the whole request, not just that field.
    """
    if value is None:
        return None
    try:
        return round(float(value), places)
    except (TypeError, ValueError):
        return None


def _i(value) -> int:
    """Coerce a SQL aggregate to a plain int."""
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _bucket_unit(period: str) -> str:
    return "hour" if period == "24h" else "day"


async def build_host_report(
    db: AsyncSession,
    host: ProxyHost,
    period: str = "30d",
    include_internal: bool = False,
) -> dict:
    """Assemble the full report for one host. LAN gateway (NAT loopback) traffic is left
    out unless ``include_internal``."""
    now = datetime.now(UTC)
    delta = PERIODS.get(period, PERIODS["30d"])
    start = now - delta
    prev_start = start - delta
    unit = _bucket_unit(period)

    # Distinct visitors / users can't come from the rollup. One raw pass answers
    # them for the overview, the previous period and every time-series bucket;
    # both sections wait on the same task.
    inc = include_internal
    distinct_task = asyncio.ensure_future(_distinct_pass(host.id, start, prev_start, unit, inc))

    # Each block opens its own session so they can genuinely run concurrently —
    # a single AsyncSession serialises its queries. Raw blocks queue for a slot.
    results = await asyncio.gather(
        _overview(host.id, start, prev_start, distinct_task, inc),
        _timeseries(host.id, start, unit, distinct_task, inc),
        _top_paths(host.id, start, inc),
        _status_and_methods(host.id, start, inc),
        _client_breakdown(host.id, start, inc),
        _geography(host.id, start, inc),
        _referrers(host.id, start, inc),
        _visitors(host.id, start, inc),
        _security(host.id, start, prev_start),
        _lifetime(host.id),
        _nodes(host.id, start, inc),
        return_exceptions=True,
    )
    # Retrieve the shared task's outcome even if both waiting sections failed first.
    await asyncio.gather(distinct_task, return_exceptions=True)

    names = [
        "overview",
        "timeseries",
        "paths",
        "responses",
        "clients",
        "geography",
        "referrers",
        "visitors",
        "security",
        "lifetime",
        "nodes",
    ]
    report: dict = {}
    for name, value in zip(names, results, strict=False):
        if isinstance(value, Exception):
            # One failing section shouldn't blank the whole report.
            logger.error("Host report section %r failed for %s: %s", name, host.id, value)
            report[name] = {"error": str(value)}
        else:
            report[name] = value

    report["host"] = {
        "id": host.id,
        "domain_names": host.domain_names or [],
        "primary_domain": (host.domain_names or ["(unnamed)"])[0],
        "forward_host": getattr(host, "forward_host", None),
        "forward_port": getattr(host, "forward_port", None),
        "enabled": getattr(host, "enabled", None),
    }
    report["meta"] = {
        "period": period,
        "include_internal": include_internal,
        "period_start": start.isoformat(),
        "period_end": now.isoformat(),
        "generated_at": now.isoformat(),
        "detail_source": "traffic_logs (subject to retention)",
        "summary_source": "traffic_rollup_hourly (latency percentiles estimated from a histogram)",
        "lifetime_source": "analytics_daily rollups",
    }
    return report


async def _nodes(host_id: str, start: datetime, inc: bool = False) -> dict:
    """Which upstream node served the traffic (load-balanced hosts): share,
    errors, latency and failovers per node."""
    from app.services import traffic_nodes

    # Mostly rollup, but the failover pairs read raw rows: take a slot.
    async with _slots(), AsyncSessionLocal() as s:
        f = tq.TrafficFilters(start=start, host_ids=[host_id], include_internal=inc)
        return await traffic_nodes.node_summary(s, f, now=datetime.now(UTC))


_DISTINCT_SQL = """
SELECT GROUPING(b) AS is_total, cur, b,
       count(DISTINCT client_ip) AS ips,
       count(DISTINCT auth_user) AS users,
       max(response_time) FILTER (WHERE is_streaming IS NOT TRUE) AS max_rt
FROM (
    SELECT timestamp >= :start AS cur, date_trunc('{unit}', timestamp, 'UTC') AS b,
           client_ip, auth_user, response_time, is_streaming
    FROM traffic_logs
    WHERE proxy_host_id = :host AND timestamp >= :prev_start{internal}
) r
GROUP BY GROUPING SETS ((cur), (cur, b))
"""  # {unit} is 'hour' or 'day' (_bucket_unit), {internal} lan_gateway.raw_filter; values are bound parameters


async def _distinct_pass(host_id: str, start: datetime, prev_start: datetime, unit: str, inc: bool = False) -> dict:
    """Distinct client IPs / users for the period, the previous period and each bucket."""
    assert unit in ("hour", "day")
    params = {"host": host_id, "start": start, "prev_start": prev_start}
    internal = lan_gateway.raw_filter(params, inc)
    async with _raw_session() as s:
        rows = (await s.execute(text(_DISTINCT_SQL.format(unit=unit, internal=internal)), params)).mappings()
        out: dict = {"current": None, "previous": None, "buckets": {}}
        for r in rows:
            if r["is_total"]:
                out["current" if r["cur"] else "previous"] = dict(r)
            elif r["cur"]:
                out["buckets"][r["b"]] = _i(r["ips"])
    return out


async def _rollup(
    host_id: str, start: datetime, end: datetime | None = None, dims=(), *, inc: bool = False, **kw
) -> list[dict]:
    async with AsyncSessionLocal() as s:
        f = tq.TrafficFilters(start=start, end=end, host_ids=[host_id], include_internal=inc)
        return await tq.aggregate(s, f, dims, **kw)


async def _overview(
    host_id: str, start: datetime, prev_start: datetime, distinct_task: asyncio.Future, inc: bool = False
) -> dict:
    """Headline numbers, and how they moved against the preceding period."""
    async with AsyncSessionLocal() as s:
        watermark = await tq.rolled_until(s)
        f = tq.TrafficFilters(start=start, host_ids=[host_id], include_internal=inc)
        rows = await tq.aggregate(s, f, ["status_class"], watermark=watermark)
        fp = tq.TrafficFilters(start=prev_start, end=start, host_ids=[host_id], include_internal=inc)
        prev_rows = await tq.aggregate(s, fp, (), watermark=watermark)

    m = tq.merge(rows)
    requests = m["requests"]
    errors = sum(r["requests"] for r in rows if (r["status_class"] or 0) >= 4)
    bots = m["bot_requests"]
    prev_requests = tq.merge(prev_rows)["requests"]
    # is_streaming rows are excluded from latency only — a websocket that
    # stayed open 40 minutes is not a 40-minute response time.
    lat = tq.latency_summary(m)

    degraded = False
    try:
        d = await asyncio.shield(distinct_task)
        cur = d["current"] or {}
        prev = d["previous"] or {}
        visitors: int | None = _i(cur.get("ips"))
        users: int | None = _i(cur.get("users"))
        max_rt = cur.get("max_rt")
        prev_visitors: int | None = _i(prev.get("ips"))
    except Exception as exc:
        if not _is_timeout(exc):
            raise
        degraded = True
        visitors = users = max_rt = prev_visitors = None

    def change(current: int | None, previous: int | None) -> float | None:
        if not previous or current is None:
            return None
        return round((current - previous) / previous * 100, 1)

    out = {
        "total_requests": requests,
        "unique_visitors": visitors,
        "bytes_sent": m["bytes_sent"],
        "bytes_received": m["bytes_received"],
        "error_count": errors,
        "error_rate": _percent(errors, requests),
        "bot_requests": bots,
        "bot_percent": _percent(bots, requests),
        "human_requests": requests - bots,
        "identified_users": users,
        "avg_response_time_ms": _f(lat["avg"]),
        "p50_response_time_ms": _f(lat["p50"]),
        "p95_response_time_ms": _f(lat["p95"]),
        "p99_response_time_ms": _f(lat["p99"]),
        "max_response_time_ms": _i(max_rt) if max_rt is not None else None,
        "requests_change_percent": change(requests, prev_requests),
        "visitors_change_percent": change(visitors, prev_visitors),
        "previous_requests": prev_requests,
        "previous_visitors": prev_visitors,
    }
    if degraded:
        out["degraded"] = True
        out["degraded_reason"] = "timeout"
    return out


async def _timeseries(
    host_id: str, start: datetime, unit: str, distinct_task: asyncio.Future, inc: bool = False
) -> dict:
    """Requests over time. Hourly for a day, daily beyond that."""
    stride = timedelta(hours=1) if unit == "hour" else timedelta(days=1)
    rows = await _rollup(host_id, start, dims=["status_class"], stride=stride, order="bucket", inc=inc)

    by_bucket: dict[datetime, list[dict]] = {}
    for r in rows:
        by_bucket.setdefault(r["bucket"], []).append(r)

    degraded = False
    try:
        visitors: dict | None = (await asyncio.shield(distinct_task))["buckets"]
    except Exception as exc:
        if not _is_timeout(exc):
            raise
        degraded = True
        visitors = None

    points = []
    for bucket in sorted(by_bucket):
        rs = by_bucket[bucket]
        m = tq.merge(rs)
        points.append(
            {
                "timestamp": bucket.isoformat() if bucket else None,
                "requests": m["requests"],
                "unique_visitors": visitors.get(bucket, 0) if visitors is not None else None,
                "bytes_sent": m["bytes_sent"],
                "errors": sum(r["requests"] for r in rs if (r["status_class"] or 0) >= 4),
                "bot_requests": m["bot_requests"],
                "avg_response_time_ms": round(m["rt_sum"] / m["rt_count"], 1) if m["rt_count"] else None,
            }
        )
    out: dict = {"bucket": unit, "points": points}
    if degraded:
        out["degraded"] = True
        out["degraded_reason"] = "timeout"
    return out


# One pass over the window answers all three path lists: per-URI figures, then
# the top N by volume, by p95 latency (at least 10 timed requests) and by errors.
_PATHS_SQL = """
WITH per AS (
    SELECT request_uri AS uri,
           count(*) AS requests,
           count(DISTINCT client_ip) AS ips,
           avg(response_time) AS avg_rt,
           coalesce(sum(bytes_sent), 0) AS bytes_sent,
           count(*) FILTER (WHERE status >= 400) AS errors,
           max(status) FILTER (WHERE status >= 400) AS error_status,
           count(*) FILTER (WHERE response_time IS NOT NULL AND is_streaming IS NOT TRUE) AS timed,
           percentile_cont(0.95) WITHIN GROUP (ORDER BY response_time)
               FILTER (WHERE response_time IS NOT NULL AND is_streaming IS NOT TRUE) AS p95,
           avg(response_time) FILTER (WHERE is_streaming IS NOT TRUE) AS timed_avg
    FROM traffic_logs
    WHERE proxy_host_id = :host AND timestamp >= :start{internal}
    GROUP BY 1
), ranked AS (
    SELECT per.*,
           row_number() OVER (ORDER BY requests DESC, uri) AS r_popular,
           row_number() OVER (PARTITION BY timed >= 10 ORDER BY p95 DESC NULLS LAST, uri) AS r_slow,
           row_number() OVER (PARTITION BY errors > 0 ORDER BY errors DESC, uri) AS r_error
    FROM per
)
SELECT * FROM ranked
WHERE r_popular <= :n OR (timed >= 10 AND r_slow <= :n) OR (errors > 0 AND r_error <= :n)
"""  # {internal} is lan_gateway.raw_filter; values are bound parameters


async def _top_paths(host_id: str, start: datetime, inc: bool = False) -> dict:
    """Which URLs this site actually serves, and which of them hurt."""
    params = {"host": host_id, "start": start, "n": TOP_N}
    sql = _PATHS_SQL.format(internal=lan_gateway.raw_filter(params, inc))

    async def run() -> dict:
        async with _raw_session() as s:
            rows = (await s.execute(text(sql), params)).mappings().all()
        popular = sorted((r for r in rows if r["r_popular"] <= TOP_N), key=lambda r: r["r_popular"])
        slowest = sorted((r for r in rows if r["timed"] >= 10 and r["r_slow"] <= TOP_N), key=lambda r: r["r_slow"])
        erroring = sorted((r for r in rows if r["errors"] > 0 and r["r_error"] <= TOP_N), key=lambda r: r["r_error"])
        return {
            "top_paths": [
                {
                    "uri": r["uri"],
                    "requests": _i(r["requests"]),
                    "unique_visitors": _i(r["ips"]),
                    "avg_response_time_ms": _f(r["avg_rt"]),
                    "bytes_sent": _i(r["bytes_sent"]),
                    "errors": _i(r["errors"]),
                    "error_rate": _percent(_i(r["errors"]), _i(r["requests"])),
                }
                for r in popular
            ],
            "slowest_paths": [
                {
                    "uri": r["uri"],
                    "requests": _i(r["timed"]),
                    "p95_response_time_ms": _f(r["p95"]),
                    "avg_response_time_ms": _f(r["timed_avg"]),
                }
                for r in slowest
            ],
            "error_paths": [
                {"uri": r["uri"], "errors": _i(r["errors"]), "example_status": r["error_status"]} for r in erroring
            ],
        }

    return await _degradable("paths", run, lambda: {"top_paths": [], "slowest_paths": [], "error_paths": []})


async def _status_and_methods(host_id: str, start: datetime, inc: bool = False) -> dict:
    async with AsyncSessionLocal() as s:
        watermark = await tq.rolled_until(s)
        f = tq.TrafficFilters(start=start, host_ids=[host_id], include_internal=inc)
        status_rows = await tq.aggregate(s, f, ["status"], watermark=watermark)
        methods = await tq.method_counts(s, f, watermark=watermark, limit=100)

    statuses = [(r["status"], r["requests"]) for r in status_rows]
    statuses.sort(key=lambda x: x[1], reverse=True)
    total = sum(c for _, c in statuses) or 0
    families = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0}
    for code, count in statuses:
        if code is None:
            families["other"] += count
        elif 200 <= code < 300:
            families["2xx"] += count
        elif 300 <= code < 400:
            families["3xx"] += count
        elif 400 <= code < 500:
            families["4xx"] += count
        elif code >= 500:
            families["5xx"] += count
        else:
            families["other"] += count

    return {
        "status_families": families,
        "status_codes": [{"status": c, "requests": n, "percent": _percent(n, total)} for c, n in statuses[:TOP_N]],
        "methods": [
            {"method": m["value"] or "UNKNOWN", "requests": m["requests"], "percent": _percent(m["requests"], total)}
            for m in methods
        ],
    }


def _parse_clients(rows: list[tuple[str | None, bool | None]]) -> dict:
    """Browser / OS / device / bot counts for a user-agent sample (CPU-bound)."""
    browsers: Counter = Counter()
    systems: Counter = Counter()
    devices: Counter = Counter()
    bot_names: Counter = Counter()
    humans = 0
    bots = 0

    for ua, is_bot in rows:
        browsers[parse_browser(ua)] += 1
        systems[parse_os(ua)] += 1
        devices[parse_device_type(ua)] += 1

        # Trust the stored classification where it exists; fall back to parsing
        # for rows written before is_bot was introduced.
        flagged = is_bot if is_bot is not None else classify_bot(ua)[0]
        if flagged:
            bots += 1
            _, name = classify_bot(ua)
            bot_names[name or "Unnamed automation"] += 1
        else:
            humans += 1

    sample = len(rows)

    def top(counter: Counter) -> list[dict]:
        return [{"name": name, "requests": n, "percent": _percent(n, sample)} for name, n in counter.most_common(TOP_N)]

    return {
        "sample_size": sample,
        "browsers": top(browsers),
        "operating_systems": top(systems),
        "devices": top(devices),
        "bots": top(bot_names),
        "human_requests": humans,
        "bot_requests": bots,
        "human_percent": _percent(humans, sample),
        "bot_percent": _percent(bots, sample),
    }


async def _client_breakdown(host_id: str, start: datetime, inc: bool = False) -> dict:
    """Browser, OS, device and bot mix.

    User-Agent strings can't be grouped in SQL, so this samples the most recent
    rows and reports how many it looked at.
    """
    totals = await _rollup(host_id, start, inc=inc)
    total = totals[0]["requests"] if totals else 0
    params = {"host": host_id, "start": start, "n": SAMPLE_LIMIT}
    internal = lan_gateway.raw_filter(params, inc)

    async def run() -> dict:
        async with _raw_session() as s:
            rows = (
                await s.execute(
                    text(
                        "SELECT user_agent, is_bot FROM traffic_logs "  # noqa: S608  {internal} is lan_gateway.raw_filter; values are bound
                        f"WHERE proxy_host_id = :host AND timestamp >= :start{internal} "
                        "ORDER BY timestamp DESC LIMIT :n"
                    ),
                    params,
                )
            ).all()
        parsed = await asyncio.to_thread(_parse_clients, [(r[0], r[1]) for r in rows])
        parsed["total_in_period"] = total
        parsed["sampled"] = parsed["sample_size"] < total
        return parsed

    def empty() -> dict:
        out = _parse_clients([])
        out.update(total_in_period=total, sampled=True)
        return out

    return await _degradable("clients", run, empty)


async def _geography(host_id: str, start: datetime, inc: bool = False) -> dict:
    params = {"host": host_id, "start": start}
    internal = lan_gateway.raw_filter(params, inc)

    async def run() -> dict:
        async with _raw_session() as s:
            # One pass: located countries and the unlocated (NULL) group together.
            rows = (
                await s.execute(
                    text(
                        "SELECT country_code, max(country_name), count(*), count(DISTINCT client_ip), "  # noqa: S608  {internal} is lan_gateway.raw_filter; values are bound
                        "coalesce(sum(bytes_sent), 0) FROM traffic_logs "
                        f"WHERE proxy_host_id = :host AND timestamp >= :start{internal} "
                        "GROUP BY country_code ORDER BY count(*) DESC"
                    ),
                    params,
                )
            ).all()
        located = [r for r in rows if r[0] is not None]
        unknown = sum(_i(r[2]) for r in rows if r[0] is None)
        top = located[:TOP_N]
        total = sum(_i(r[2]) for r in top) + unknown
        return {
            "countries": [
                {
                    "country_code": r[0],
                    "country_name": r[1] or r[0],
                    "requests": _i(r[2]),
                    "unique_visitors": _i(r[3]),
                    "bytes_sent": _i(r[4]),
                    "percent": _percent(_i(r[2]), total),
                }
                for r in top
            ],
            "unlocated_requests": unknown,
        }

    return await _degradable("geography", run, lambda: {"countries": [], "unlocated_requests": 0})


async def _referrers(host_id: str, start: datetime, inc: bool = False) -> dict:
    """Where visitors arrived from. Direct traffic sends no Referer at all."""
    params = {"host": host_id, "start": start, "lim": TOP_N + 1}
    internal = lan_gateway.raw_filter(params, inc)

    async def run() -> dict:
        async with _raw_session() as s:
            # One pass: the "direct" group (no referer) sorts first, then the top referers.
            rows = (
                await s.execute(
                    text(
                        "SELECT NULLIF(referer, '') AS ref, count(*) AS n FROM traffic_logs "  # noqa: S608  {internal} is lan_gateway.raw_filter; values are bound
                        f"WHERE proxy_host_id = :host AND timestamp >= :start{internal} "
                        "GROUP BY 1 ORDER BY (NULLIF(referer, '') IS NULL) DESC, n DESC LIMIT :lim"
                    ),
                    params,
                )
            ).all()
        direct = sum(_i(r[1]) for r in rows if r[0] is None)
        named = [(r[0], _i(r[1])) for r in rows if r[0] is not None][:TOP_N]

        # Group by originating domain as well as exact URL — "which site sends me
        # traffic" is usually the more useful question.
        domains: Counter = Counter()
        for ref, count in named:
            try:
                domain = ref.split("//", 1)[-1].split("/", 1)[0].lower()
            except Exception:
                domain = ref
            domains[domain] += count

        return {
            "referrers": [{"referer": ref, "requests": n} for ref, n in named],
            "referring_domains": [{"domain": d, "requests": n} for d, n in domains.most_common(TOP_N)],
            "direct_requests": direct,
        }

    return await _degradable("referrers", run, lambda: {"referrers": [], "referring_domains": [], "direct_requests": 0})


async def _visitors(host_id: str, start: datetime, inc: bool = False) -> dict:
    params = {"host": host_id, "start": start, "n": TOP_N}
    internal = lan_gateway.raw_filter(params, inc)

    async def run() -> dict:
        async with _raw_session() as s:
            top_ips = (
                await s.execute(
                    text(
                        "SELECT client_ip, count(*), max(country_name), coalesce(sum(bytes_sent), 0), "  # noqa: S608  {internal} is lan_gateway.raw_filter; values are bound
                        "max(timestamp), count(*) FILTER (WHERE is_bot IS TRUE) FROM traffic_logs "
                        f"WHERE proxy_host_id = :host AND timestamp >= :start{internal} "
                        "GROUP BY client_ip ORDER BY count(*) DESC LIMIT :n"
                    ),
                    params,
                )
            ).all()
            users = (
                await s.execute(
                    text(
                        "SELECT auth_user, count(*), count(DISTINCT client_ip), max(timestamp) FROM traffic_logs "  # noqa: S608  {internal} is lan_gateway.raw_filter; values are bound
                        f"WHERE proxy_host_id = :host AND timestamp >= :start{internal} AND auth_user IS NOT NULL "
                        "GROUP BY auth_user ORDER BY count(*) DESC LIMIT :n"
                    ),
                    params,
                )
            ).all()

        return {
            "top_ips": [
                {
                    "client_ip": r[0],
                    "requests": _i(r[1]),
                    "country_name": r[2],
                    "bytes_sent": _i(r[3]),
                    "last_seen": r[4].isoformat() if r[4] else None,
                    "bot_requests": _i(r[5]),
                }
                for r in top_ips
            ],
            "authenticated_users": [
                {
                    "username": r[0],
                    "requests": _i(r[1]),
                    "distinct_ips": _i(r[2]),
                    "last_seen": r[3].isoformat() if r[3] else None,
                }
                for r in users
            ],
        }

    return await _degradable("visitors", run, lambda: {"top_ips": [], "authenticated_users": []})


async def _security(host_id: str, start: datetime, prev_start: datetime) -> dict:
    """What attacked this host, how, and whether it got through."""
    scoped = and_(ThreatEvent.proxy_host_id == host_id, ThreatEvent.timestamp >= start)

    async with AsyncSessionLocal() as s:
        totals = (
            await s.execute(
                select(
                    func.count(ThreatEvent.id),
                    func.count(distinct(ThreatEvent.client_ip)),
                    func.sum(case((ThreatEvent.action_taken == "blocked", 1), else_=0)),
                    func.sum(case((ThreatEvent.action_taken == "blocklisted", 1), else_=0)),
                    func.sum(case((ThreatEvent.action_taken == "logged", 1), else_=0)),
                ).where(scoped)
            )
        ).first()

        previous = (
            await s.execute(
                select(func.count(ThreatEvent.id)).where(
                    and_(
                        ThreatEvent.proxy_host_id == host_id,
                        ThreatEvent.timestamp >= prev_start,
                        ThreatEvent.timestamp < start,
                    )
                )
            )
        ).scalar() or 0

        categories = (
            await s.execute(
                select(ThreatEvent.category, func.count(ThreatEvent.id))
                .where(scoped)
                .group_by(ThreatEvent.category)
                .order_by(func.count(ThreatEvent.id).desc())
                .limit(TOP_N)
            )
        ).all()

        severities = (
            await s.execute(
                select(ThreatEvent.severity, func.count(ThreatEvent.id))
                .where(scoped)
                .group_by(ThreatEvent.severity)
                .order_by(func.count(ThreatEvent.id).desc())
            )
        ).all()

        attackers = (
            await s.execute(
                select(
                    ThreatEvent.client_ip,
                    func.count(ThreatEvent.id),
                    func.max(ThreatEvent.timestamp),
                    func.max(ThreatEvent.category),
                    func.sum(case((ThreatEvent.action_taken.in_(("blocked", "blocklisted")), 1), else_=0)),
                )
                .where(scoped)
                .group_by(ThreatEvent.client_ip)
                .order_by(func.count(ThreatEvent.id).desc())
                .limit(TOP_N)
            )
        ).all()

        targets = (
            await s.execute(
                select(ThreatEvent.request_uri, func.count(ThreatEvent.id))
                .where(scoped)
                .group_by(ThreatEvent.request_uri)
                .order_by(func.count(ThreatEvent.id).desc())
                .limit(TOP_N)
            )
        ).all()

        rules = (
            await s.execute(
                select(ThreatEvent.rule_name, func.count(ThreatEvent.id))
                .where(and_(scoped, ThreatEvent.rule_name.isnot(None)))
                .group_by(ThreatEvent.rule_name)
                .order_by(func.count(ThreatEvent.id).desc())
                .limit(TOP_N)
            )
        ).all()

        daily = (
            await s.execute(
                select(
                    func.date_trunc("day", ThreatEvent.timestamp).label("bucket"),
                    func.count(ThreatEvent.id),
                )
                .where(scoped)
                .group_by("bucket")
                .order_by("bucket")
            )
        ).all()

    total_events = totals[0] or 0
    blocked = (totals[2] or 0) + (totals[3] or 0)

    return {
        "total_events": total_events,
        "unique_attackers": totals[1] or 0,
        "blocked": totals[2] or 0,
        "blocklisted": totals[3] or 0,
        "logged_only": totals[4] or 0,
        "blocked_percent": _percent(blocked, total_events),
        "previous_period_events": previous,
        "events_change_percent": (round((total_events - previous) / previous * 100, 1) if previous else None),
        "by_category": [{"category": c or "uncategorised", "events": n} for c, n in categories],
        "by_severity": [{"severity": sv or "unknown", "events": n} for sv, n in severities],
        "top_attackers": [
            {
                "client_ip": r[0],
                "events": r[1],
                "last_seen": r[2].isoformat() if r[2] else None,
                "category": r[3],
                "blocked": r[4] or 0,
            }
            for r in attackers
        ],
        "targeted_paths": [{"uri": r[0], "events": r[1]} for r in targets],
        "triggered_rules": [{"rule_name": r[0], "events": r[1]} for r in rules],
        "daily": [{"date": r[0].strftime("%Y-%m-%d") if r[0] else None, "events": r[1]} for r in daily],
    }


async def _lifetime(host_id: str) -> dict:
    """Totals since the host was created, from rollups rather than raw logs.

    These survive retention pruning, so this is the only honest source for
    "total traffic ever" — which is exactly what a site owner asks for.
    """
    async with AsyncSessionLocal() as s:
        row = (
            await s.execute(
                select(
                    func.coalesce(func.sum(AnalyticsDaily.total_requests), 0),
                    func.coalesce(func.sum(AnalyticsDaily.blocked_requests), 0),
                    func.coalesce(func.sum(AnalyticsDaily.total_threats), 0),
                    func.coalesce(func.sum(AnalyticsDaily.bytes_sent), 0),
                    func.coalesce(func.sum(AnalyticsDaily.bytes_received), 0),
                    func.coalesce(func.sum(AnalyticsDaily.bot_requests), 0),
                    func.min(AnalyticsDaily.date),
                    func.max(AnalyticsDaily.date),
                    func.count(AnalyticsDaily.id),
                    func.max(AnalyticsDaily.unique_ips),
                ).where(AnalyticsDaily.proxy_host_id == host_id)
            )
        ).first()

        busiest = (
            await s.execute(
                select(AnalyticsDaily.date, AnalyticsDaily.total_requests)
                .where(AnalyticsDaily.proxy_host_id == host_id)
                .order_by(AnalyticsDaily.total_requests.desc())
                .limit(1)
            )
        ).first()

        countries = (
            await s.execute(
                select(
                    AnalyticsGeo.country_code,
                    func.coalesce(func.sum(AnalyticsGeo.requests), 0),
                    func.coalesce(func.sum(AnalyticsGeo.threats), 0),
                )
                .where(AnalyticsGeo.proxy_host_id == host_id)
                .group_by(AnalyticsGeo.country_code)
                .order_by(func.sum(AnalyticsGeo.requests).desc())
                .limit(TOP_N)
            )
        ).all()

    days = row[8] or 0
    total = _i(row[0])

    return {
        "total_requests": total,
        "blocked_requests": _i(row[1]),
        "total_threats": _i(row[2]),
        "bytes_sent": _i(row[3]),
        "bytes_received": _i(row[4]),
        "bot_requests": _i(row[5]),
        "first_date": row[6],
        "last_date": row[7],
        "days_with_traffic": days,
        "avg_requests_per_day": round(total / days, 1) if days else 0.0,
        # Peak single-day unique IPs, not a lifetime distinct count: the rollups
        # store a daily figure, and summing those would count a returning
        # visitor once per day.
        "peak_daily_unique_ips": _i(row[9]),
        "busiest_day": ({"date": busiest[0], "requests": busiest[1]} if busiest else None),
        "top_countries": [{"country_code": c, "requests": _i(n), "threats": _i(t)} for c, n, t in countries],
    }
