# 14 — Admin pages are slow because they scan raw traffic logs

**Severity:** High
**Status:** Partly done (2026-12-17): everything except the new rollup tables, which are deferred. See *What shipped* at the end.
**Answers:** "the UI takes time to render" / "pages are slow to load"

## TL;DR

The slow pages aren't slow because of the number of requests. They're slow because a few endpoints
aggregate up to 30 days of **raw** `traffic_logs` (4.65M rows, 3.1 GB) on every load, when the
hourly rollup (`traffic_rollup_hourly`) already holds most of what they need. The worst measured
case is **112 s** for one query of the host report.

The UI makes it worse in four ways:

- The Analytics page re-renders every second and polls even in hidden tabs.
- Every page waits for the login check before it fetches anything.
- About 25 pages refetch everything whenever their browser tab regains focus.
- The chart library is downloaded on every page.

The `/api/traffic/*` endpoints behind the Traffic page are already mostly rollup-backed, cached
and time-limited. Use them as the pattern to copy.

## Evidence

Production (.13, the LXC on pve-main, under disk contention from scooby), 2026-12-17. These are
approximations of each endpoint's main query, run read-only in `psql`:

| Page / request | Query | Time |
|---|---|---|
| Host report, default 30d, busiest host | `percentile_cont(0.95)` of `response_time` for one host, 30 days, raw rows. The page runs about 20 aggregates like this at once (`host_report_service.py:101-114`) | **111.9 s** |
| Analytics dashboard, 7d, cache miss | distinct (host, client_ip, hour) over 14 days, raw (`_VISITORS_SQL`, `analytics.py:196-245`) | **54.7 s** |
| Analytics › Security, auth errors | `status IN (401,403)` over 30 days (`analytics.py:551-635`) | **46.0 s** |
| Geo map, 7d | `GROUP BY country_code` over raw rows (`traffic.py:493-503`) | 7.8 s |
| Traffic page top path / IP / country, 7d | `GROUP BY request_uri` over raw rows; the page fires 3-4 at once (`traffic_query.py:557-591`) | 7.1 s each |
| System page throughput, 7d | raw epoch-bucket `GROUP BY` (`system_service.py:434-446`) | 1.8 s (24h: 0.28 s) |
| System page, every 30 s | `SELECT count(*) FROM traffic_logs` (`system_service.py:350`) | 0.27 s |

**Re-measured 2026-12-17 on the new VM (192.168.0.8, its own disk, same data):** host-report p95
5.7 s, visitors 14d 1.8 s, auth errors 30d 0.09 s, geo 7d 0.28 s, top paths 7d 0.32 s. Moving off .13
took away most of the cost; the host report (about 20 of those 5.7 s aggregates at once on 2 vCPUs)
and the UI-side problems remain. The new rollup tables in "Suggested order" step 3 are deferred
until a raw query is slow again on the VM.

Table and index sizes (`pg_stat_user_tables`, `pg_stat_user_indexes`):

```
traffic_logs  4,652,638 rows  3116 MB total
  traffic_logs_pkey                        593 MB
  idx_traffic_logs_host_upstream_server_ts 326 MB   12 scans
  idx_traffic_logs_host_timestamp          292 MB   3,077 scans
  idx_traffic_logs_upstream_host_ts        184 MB   0 scans   <- unused
  idx_traffic_logs_timestamp_status        106 MB   33,070 scans
  ix_traffic_logs_client_ip                 87 MB   13 scans
  ix_traffic_logs_is_bot                    87 MB   0 scans   <- unused
  ix_traffic_logs_status                    86 MB   11,736 scans
seq_scan = 2, idx_scan = 47,908
```

Almost nothing does a full table scan, so the problem isn't missing indexes. It's how many rows
fall inside a 7-30 day window. Rows are wide too (`request_headers` and `user_agent` are stored on
every row), so every scan reads a lot of pages. Retention is 30 days (`retention_service.py:20`),
so a "30d" view reads the whole table.

## Findings: API

Ranked by measured cost. Paths are under `backend/app`.

1. **Host report** (`GET /api/reports/hosts/{id}`, default 30d), `services/host_report_service.py`:
   - About 20 raw aggregates in 11 concurrent sessions, with no semaphore and no statement timeout.
     They include `percentile_cont` ×4 (`:192-194, :311, :323`), `count(DISTINCT client_ip)`, and
     the previous period as well.
   - `_client_breakdown` (`:411-427`) pulls 50,000 user-agent strings into Python and parses them
     on the event loop.
   - **Fix:** take counts, status, bytes, latency (the rollup has a latency histogram) and the
     time series from `traffic_query.aggregate`. Run whatever truly needs raw rows as one
     `GROUPING SETS` pass behind a semaphore and `SET LOCAL statement_timeout`. Sample about 5k
     user agents, in a thread.
2. **Analytics dashboard** (`GET /api/analytics/dashboard`), `api/routes/analytics.py:196-245, :324`:
   - `_VISITORS_SQL` runs a distinct over raw rows back to `prev_start`.
   - `_TOP_SQL` uses five grouping sets, with a 9-branch `ILIKE` CASE on `user_agent` for every
     row.
   - The 5-30 min cache means every TTL someone waits up to a minute.
   - **Fix:** add a new hourly table of distinct `(proxy_host_id, client_ip)` and sum it for
     visitors, or use HLL. Add hourly rollups for country, browser family and referrer host.
     Refresh in the background and serve stale data while it refreshes.
3. **Auth errors** (`GET /api/analytics/auth-errors`), `analytics.py:551-635`:
   - Four sequential raw queries.
   - Cached only 30 s even for 90d (`:701`).
   - **Fix:** take counts and top hosts from `traffic_rollup_hourly`, which keeps status. For recent
     events and top IPs, add a partial index `(timestamp) WHERE status IN (401,403)`. Cache by
     period length.
4. **Geo heatmaps** (`GET /api/traffic/geo/heatmap`, `/geo/city-heatmap`), `api/routes/traffic.py:485-556`:
   - Uncached raw `GROUP BY`s.
   - The city version also joins `ip_enrichments` with `count(DISTINCT client_ip)`.
   - **Fix:** add a `(bucket, host, country_code)` rollup, or reuse `analytics_geo`. Add
     `cached_json` and a statement timeout.
5. **Traffic top lists** (`GET /api/traffic/top` for path, client_ip and country), `services/traffic_query.py:548-591`:
   - Each runs its own raw scan.
   - The filter bar asks for countries again with a different limit (50 vs 10), so the server cache
     misses (`components/traffic/traffic-filters.tsx:72`).
   - **Fix:** one `GROUPING SETS` pass for all dimensions. For ranges over 24h, use a daily top-N
     rollup. The UI fetches countries once and slices.
6. **System page** (`GET /api/system/status`, `/throughput`, `/metrics`), `services/system_service.py`:
   - `count(*)` on every poll (`:350`).
   - `container.stats()` for each container, one after another.
   - `psutil.cpu_percent(interval=0.1)` blocks the event loop (`:158`).
   - Throughput reads raw rows (`:434`).
   - `/metrics?period=30d` returns about 43k full ORM rows (`:386-404`).
   - **Fix:** use `pg_class.reltuples` for counts, build the status snapshot in the background, get
     throughput from `traffic_query.aggregate`, and downsample metrics with `date_bin` to about
     300 points.
7. **Known-IP report** (`GET /api/known-ips/report/{ip}`), `api/routes/known_ips.py:293-389`:
   - Seven sequential aggregates, with only the single-column `client_ip` index to use.
   - Loads 50 full `TrafficLog` rows and every `ProxyHost`.
   - **Fix:** replace `ix_traffic_logs_client_ip` with `(client_ip, timestamp)`, combine the
     queries, and select only the columns needed.
8. **Backends / failover** (`GET /api/traffic/nodes`), `traffic_query.py:594-612`:
   - `upstream_failover IS TRUE OR upstream_addr LIKE '%,%'` has no index, so the whole window is
     read.
   - **Fix:** add a partial index, or keep failover pairs in the rollup.
9. **Updates page** (`/api/updates/check/app`, `/check/base-images`), `services/update_service.py:118, 186-235`:
   - Calls GitHub and Docker Hub live, one image after another.
   - **Fix:** serve the Redis result the background checker already writes
     (`ghostwire:update_check`), and run the image checks with `asyncio.gather`.
10. **Lists returning heavy columns:**
    - `GET /api/honeypot/hits` returns `request_headers` and `request_body` for 200 rows
      (`schemas/honeypot.py:65-66`).
    - `GET /api/traffic` allows `skip` up to 100,000 (OFFSET), and defaults to all time when no
      range is given (`traffic.py:102, :118`).
    - **Fix:** use a slim list schema, keyset pagination on `(timestamp, id)`, and a 24h
      server-side default.
11. **Small, uncached stats:**
    - `/api/agent-detection/stats` and `/api/honeypot/stats` run 8-9 sequential `COUNT`s each.
    - `/api/waf/threats/by-host` runs one query per host.
    - **Fix:** merge the counts with `FILTER` clauses and cache them for 30 s.

### Write path (every proxied request)

These are what make reads and writes compete on a slow disk:

- **Two unused indexes:** `idx_traffic_logs_upstream_host_ts` (184 MB) and `ix_traffic_logs_is_bot`
  (87 MB) have 0 scans but are updated on every insert. Drop them in a migration. Re-check
  `ix_traffic_logs_status` once auth-errors moves to the rollup.
- **Upstream lookup per request:** `POST /api/internal/traffic/log` (`api/routes/internal.py:126-130`)
  selects full `UpstreamServer` rows on every request with an upstream. Cache
  `(id, host, port)` per host in memory, like `services/host_lookup.py`, and invalidate it on
  upstream writes.
- **Honeypot hits enrich inline:** `POST /api/internal/honeypot/hit` (`internal.py:497-511`) calls
  `enrich_ip` (ip-api plus reverse DNS, 10 s timeout) inside the open transaction, then commits
  with synchronous commit on. Queue the enrichment instead and use `_async_commit`.
- **Session activity:** `update_activity` (`services/session_service.py:149`) commits
  synchronously. Use `synchronous_commit` off.

## Findings: UI

Paths are under `frontend/src`. The React Query defaults are fine: `staleTime` 60 s and
`refetchOnWindowFocus: false` (`app/providers.tsx:16-17`), and its `refetchInterval` pauses in
hidden tabs. The trouble is the pages that don't use it.

1. **Analytics page**, `app/(dashboard)/dashboard/analytics/page.tsx:158-195`:
   - Auto-refresh is on by default. Its countdown calls `setCountdown` every second, which
     re-renders the whole page: 5 charts, or the Leaflet map on Security.
   - It refetches the dashboard and realtime data every 30 s, plus realtime every 15 s. Both are
     plain `setInterval`s, so they keep running in hidden tabs.
   - It defaults to 7d, and nothing renders until the dashboard response arrives.
   - **Fix:**
     - Move the countdown into its own component.
     - Use `useQuery` with `refetchInterval`, and turn auto-refresh off by default.
     - Default the period to 24h.
     - Split the raw-scan fields into a second request, so the rollup-backed cards show first.
2. **System page**, `app/(dashboard)/dashboard/system/page.tsx:146, :154`:
   - `setInterval(30000)` on `/api/system/status` with no visibility check.
   - **Fix:** use `useQuery` with a 60 s `refetchInterval`.
3. **Login check blocks every page**, `app/(dashboard)/layout.tsx:23-47`:
   - Shows a spinner until `authClient.getSession()` returns, so no page request starts before
     that round trip.
   - **Fix:** check the session cookie in `proxy.ts` (its matcher only covers `/api` today), or
     render at once and let the 401 handler (`lib/api.ts`) redirect.
4. **Refetch on every focus**, `lib/use-page-data.ts`:
   - Refetches everything when a tab has been hidden for more than 2 s, however fresh the data is.
   - About 25 pages and components use it, including the layout's kill-switch check and update
     banner.
   - Threats and Honeypot also flash the full skeleton.
   - **Fix:** move these to React Query, or only refetch when the data is more than 60 s old.
5. **Security tab waits for its slowest request**, `components/analytics/security-tab.tsx:131-140`:
   - One `Promise.all` over 4 endpoints, so the slowest (auth-errors 90d) holds up the whole tab,
     and one failure empties it.
   - **Fix:** one `useQuery` per section.
6. **Geo map scans again on every visit**, `components/geo-heatmap.tsx:243-269`:
   - Fetches in `useEffect`, and Radix tabs unmount when you leave them.
   - **Fix:** use `useQuery` with a `staleTime`, and only load the map on "Show map".
7. **recharts on every page**, `components/ip-actions-provider.tsx:7`:
   - `IpReport` is imported statically into the dashboard layout.
   - **Fix:** load `IpReport` and `KnownIpQuickAdd` with `next/dynamic`.
8. **Analytics › Logs has no time limit**, `lib/queries/traffic.ts:509-531`:
   - Sends no `range`, so a search becomes a contains-match over all 4.6M rows.
   - **Fix:** send `range=24h` by default, or drop the tab now that the Traffic page covers it.
9. **Wrong numbers from fixed limits:**
   - Host pickers bypass the cache and stop at the API's default 50 (`waf/page.tsx:119`,
     `rules/page.tsx:274`, `honeypot/page.tsx:189`, `geoip/page.tsx:136`,
     `rate-limits/page.tsx:95`, `honeypot-tabs.tsx:138`). Use `useProxyHosts`.
   - The dashboard counts hosts and certificates with `.length` of a 50-row fetch
     (`dashboard/page.tsx:33-34`). Use `X-Total-Count`.
   - Threats filters only the newest 200 events and actors (`threats/page.tsx:121-144, :315-325`).
     Use the existing (unused) `useWafEvents` hook with server-side filters and paging.
10. **Dead hooks:** `useHoneypotHits`, `useHoneypotStats`, `useFirewallStatus` and `useWafEvents`
    are never used. Adopt them (see 9) or remove them.

### Polling inventory

| Component | Endpoint | Interval | Runs when hidden |
|---|---|---|---|
| `analytics/page.tsx:162` | `/api/analytics/realtime` | 15 s | yes |
| `analytics/page.tsx:182` | page re-render every 1 s; dashboard + realtime every 30 s | 30 s, on by default | yes |
| `system/page.tsx:154` | `/api/system/status` | 30 s | yes |
| `layout/update-banner.tsx:38` (every page) | `/api/updates/available` | 5 min | yes |
| `settings/updates/page.tsx:164`, `system/updates-tab.tsx:118` | `/api/updates/status/:id` | 2-3 s, only during an update | yes |
| `useTrafficStats` (`queries/dashboard.ts:43`) | `/api/traffic/stats` (cached 60 s) | 60 s | no |
| `useAgentDetectionStats`, `useAgentDetections` | `/api/agent-detection/*` | 30 s | no |

## Suggested order

1. **Quick wins, no migration:**
   - Analytics page countdown, auto-refresh and hidden-tab polling.
   - System page: `reltuples`, throughput from the rollup, downsampled metrics.
   - `next/dynamic` for `IpReport`.
   - Caches and statement timeouts on geo and auth-errors.
   - Shared country query on the Traffic page.
   - Updates page served from Redis.
2. **Host report onto the rollup.** This is the single biggest win, at 112 s.
3. **One migration:**
   - New rollups: hourly distinct visitors, country, browser family, referrer host.
   - Backfill 30 days from `traffic_logs` in batches.
   - Partial index for 401/403.
   - Replace `ix_traffic_logs_client_ip` with `(client_ip, timestamp)`.
   - Drop the two unused indexes.
4. **Write path:** upstream cache, async honeypot enrichment, session commit.
5. **UI structure:** auth gate, `usePageData` to React Query, the Security tab split, and the
   correctness fixes in UI finding 9.

Re-measure the table above afterwards on the new VM (192.168.0.8). Moving off .13 takes away the
disk contention by itself, so compare against a fresh baseline there before calling a fix done.

## What shipped (2026-12-17)

Steps 1, 2, 4 and 5 are done, and so is the index drop from step 3 (migration 0025). The rest of
step 3 is **deferred**:

- the new rollups (hourly distinct visitors, country, browser, referrer) and their backfill;
- the partial 401/403 index;
- `(client_ip, timestamp)` in place of `ix_traffic_logs_client_ip`.

After moving to the new VM, the worst raw queries take seconds rather than minutes. Picking these
back up should depend on fresh numbers from production.

- **Host report:** totals, status codes, bytes, bots, latency and the time series now read the
  rollup.
  - Distinct visitors, paths, geography and referrers stay raw, but run in a few merged passes,
    limited to 3 at a time and with a 20 s timeout each.
  - A section that times out comes back marked `degraded`, and the page says so.
  - p50, p95 and p99 are now estimated from the rollup's histogram.
- **System page:**
  - row counts come from `n_live_tup`;
  - CPU is sampled without blocking;
  - the parts are gathered concurrently;
  - the response is cached for 15 s;
  - throughput comes from the rollup;
  - metrics are downsampled to about 300 points.
- **Geo and auth errors:** cached by period, with statement timeouts. The 401/403 counts come from
  the rollup.
- **Updates:** served from Redis within the check interval; `?force=true` for a live check.
- **Write path:**
  - upstream servers are cached in memory (`services/upstream_lookup.py`);
  - honeypot enrichment runs in the background;
  - log-type commits use `synchronous_commit off`.
- **Small stats:** agent detection, honeypot, WAF by host and the known-IP report each use one or
  two queries, with 30 s caches where it makes sense.
- **UI:**
  - auth gate in `proxy.ts`, and the layout renders straight away;
  - React Query everywhere, with no polling of hidden tabs;
  - the Security tab is split into independent queries;
  - honeypot lists come without payloads;
  - the geo map only loads when asked for;
  - proxy hosts are fetched in pages.
