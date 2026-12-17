# 15 — LAN gateway: log NAT-loopback traffic as internal

**Severity:** Medium
**Status:** Done (2026-12-17), with the limits listed under *What shipped*.
**Answers:** "why is it logging my gateway 192.168.0.1?" / "can we exempt our own traffic?"

## TL;DR

LAN devices that reach a site through its public hostname go out to the WAN address and come back
in through the port forward (NAT loopback). The router rewrites their source address to its own,
so the proxy sees **192.168.0.1** instead of the real device. On 2026-12-17 that was 58% of all
logged requests (1,842 of 3,203 in 30 minutes). Most of it was telemetry from our own services on
.13 (scooby's API, web, scheduler and Celery workers, plus pacific-errands-app) sending to
`ghostwire.analytics.err403.com`.

Add a **LAN gateway** setting. Traffic from those addresses is logged and labelled
"LAN (via gateway)", skips the WAF, rate limiting and AI-agent detection, and is hidden from the
dashboards unless a "Show internal traffic" switch is on.

## Evidence (2026-12-17)

- **Mechanism:** a tagged request from 192.168.0.109 to the WAN IP (203.86.201.144) was logged
  with `remote_addr` 192.168.0.1.
- **Senders:** `ss` in each container's network namespace on .13 showed 31 established connections
  to the WAN IP: 30 from scooby's containers and 1 from pacific-errands-app.
- **Outside traffic is unaffected:** the port forward keeps the visitor's real address (public IPs
  are logged throughout), so only LAN-originated traffic can show up as the gateway.
- **Stopgap:** 192.168.0.1 was added to Trusted IPs at 22:14 UTC. Logged gateway requests went
  from about 60 a minute to 0. Trusted IPs skip logging entirely, which is why this setting is
  needed.

## Decisions (Gareth, 2026-12-17)

| Question | Answer |
|---|---|
| WAF on gateway traffic? | **Skip.** Accepted trade-off: an attack from a compromised LAN device through the public hostnames is neither blocked nor recorded by the WAF. |
| Dashboards | **Hidden by default, with a switch.** Visitors, countries, top IPs and charts show outside traffic; "Show internal traffic" brings it back. The request log lists it, labelled. |
| Rate limiting, agent detection | **Skipped.** Every LAN device shares one address, so a rate limit would throttle the whole LAN, and merged bursts could score as an AI agent and get the labyrinth served to the LAN. |
| Auto-ban | Never applies to it (private addresses are already never banned). |

## Design

1. **Setting.** `lan_gateway_ips`: a JSON list of IPs or CIDRs, validated, admin-only, edited
   through a dedicated `GET/PUT /api/settings/network` (refused by the generic `/api/settings/{key}`
   routes, as the analytics keys are). It is held in memory by a small service, refreshed on save
   and every 60 s.
   - **Suggestion:** GET also returns the private, non-Docker client IP with the most requests to
     public hostnames over the last hour. The UI offers it as "Detected 192.168.0.1 (N requests).
     Use this?" The API container can't see the VM's real default gateway, so this is a heuristic
     the admin confirms.
   - Also offered in first-run setup.
2. **Lua.** A new `/api/internal/lan-gateways` endpoint, loaded and cached in `init.lua` alongside
   the trusted IPs (same CIDR matching), with `init.is_lan_gateway(ip)`.
   - Skip in `waf.lua`, `rate_limit.lua` and `agent_detect.access/log`.
   - Keep `traffic_logger.lua` logging as normal.
3. **No column on `traffic_logs`.** "Internal" means `client_ip = ANY(lan_gateway_ips)`, worked out
   at query time. This avoids rewriting about 2.7M rows, and a settings change reinterprets history
   automatically.
4. **Rollups.** Migration: add `internal boolean NOT NULL DEFAULT false` to `traffic_rollup_hourly`
   and `traffic_rollup_method_hourly`, and include it in both primary keys.
   - The roll-up groups by `client_ip = ANY(:gateways)`.
   - The retained 30-day window is re-rolled from raw rows after the migration and whenever the
     setting changes (background job with `heartbeat`/`job`).
   - Older rollups keep `internal = false`.
5. **Queries.**
   - `traffic_query.aggregate()` and the raw paths take `include_internal` (default False). That
     means `internal = false` on rollups and `client_ip <> ALL(:gateways)` on raw rows.
   - The same applies to the analytics dashboard, top lists, geo, auth errors and the host report.
   - The request list keeps everything, with an `is_internal` flag on each row.
6. **UI.**
   - **Settings → Network section:** the gateway list, plus the suggestion with "Use this".
   - **Traffic and Analytics:** a "Show internal traffic" switch, kept in the URL so links keep it.
   - **IP display:** gateway IPs show the label "LAN (via gateway)", through the known-IP label
     mechanism or a synthetic entry.
7. **Cut-over.** On release, remove 192.168.0.1 from Trusted IPs, so it's logged as internal
   instead of skipped. Do this once the gateway setting is saved.

## Related

Split DNS fixes the root cause for anything it covers. A UniFi local record
`ghostwire.analytics.err403.com → 192.168.0.8` makes LAN devices connect to the proxy directly, so
they show their real IP (for example .13) and the router stops looping the traffic. Don't use
`*.err403.com`: `send`, `rsend` (mail provider) and `telemetry` (Cloudflare-only) must still
resolve publicly.

## What shipped (2026-12-17)

Built as designed: the setting is under Settings → Network, Lua skips gateway traffic in the WAF,
rate limiting and agent detection, migration 0026 adds `internal` to both rollup tables, and the
"Show internal traffic" switch (URL `include_internal=true`) is on Traffic, Analytics and the host
report.

**Limits:**
- **Trends and the host report's lifetime section ignore the switch.** They read `analytics_daily`
  and `analytics_geo`, a separate long-range rollup with no internal dimension, so gateway traffic
  still counts there. Fixing that needs a migration on those tables.
- **The system page's throughput chart always includes internal traffic**, because it shows the
  load the proxy carried.
- **Re-rolling:** the rollups are re-rolled one day at a time in the background when the saved
  list first differs from the list they were built with. Until that finishes, rollup-based
  figures can still count gateway traffic.
- **First-run setup has no gateway step.** Detection covers it instead (below).

**Auto-detection (added the same day, at Gareth's request):**
- The install and upgrade scripts write the VM's default gateway to `.env` as
  `HOST_DEFAULT_GATEWAY` (the containers can only see Docker's).
- Settings › Network offers that address first.
- The API also saves it once, by itself, when no list has ever been saved and at least 20
  requests from public addresses arrived in the last day. That check matters: a router that
  rewrites the source of all forwarded traffic would make the gateway every visitor.
- Saving a gateway, by hand or automatically, takes it off Trusted IPs, so it is logged as
  internal instead of skipped.

**Production cut-over, 2026-12-17 05:39 UTC:** 192.168.0.1 was saved as the gateway and removed
from Trusted IPs. The 30-day re-roll took about 30 s (709 of 720 hours had gateway traffic).
