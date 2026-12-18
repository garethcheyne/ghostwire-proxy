# 16 — IP hover card everywhere, with block / firewall-ban actions

**Severity:** Medium
**Status:** Done (2026-12-17)
**Answers:** "anywhere there is an IP address this hover card should exist, and I should be able to ban
from it: WAF ban or firewall ban"

## TL;DR

`frontend/src/components/ip-address.tsx` (`IpAddress`) already shows the hover card: location,
network, reputation, "Label this IP" and "View traffic". It's used in 16 places, but about 20 others
print a bare IP. Use it everywhere, and add **Block** (24 h / 7 days / permanent) and **Firewall ban**
to the card, with the IP's current status and **Unblock** when it's blocked.

## Places that print a bare IP (2026-12-17)

| File | Lines |
|---|---|
| `app/(dashboard)/dashboard/agent-detection/page.tsx` | 338, 345, 380, 418 (`served_to_ip`) |
| `app/(dashboard)/dashboard/firewalls/page.tsx` | 457 |
| `app/(dashboard)/dashboard/honeypot/page.tsx` | 558, 587, 639 |
| `app/(dashboard)/dashboard/known-ips/page.tsx` | 93, 222 |
| `app/(dashboard)/dashboard/proxy-hosts/[id]/report/page.tsx` | 634, 673 |
| `app/(dashboard)/dashboard/threats/page.tsx` | 698 |
| `components/access/auth-walls-panel.tsx` | 972 |
| `components/analytics/logs-tab.tsx` | 273, 339 |
| `components/analytics/security-tab.tsx` | 455 |
| `components/threats/actor-columns.tsx` | 83 |
| `components/threats/event-columns.tsx` | 79 |
| `components/threats/honeypot-tabs.tsx` | 487, 499 |
| `components/traffic/requests-table.tsx` | 94, 261 |

Line numbers are from before the enhancement 14 frontend changes, so re-grep for `client_ip`,
`ip_address` and `served_to_ip` in JSX. Leave the copies inside text inputs and forms as they are.

## Backend changes (`backend/app/api/routes/waf.py`)

- **`POST /api/waf/actors/{ip}/block`** is permanent-only today.
  - Accept an optional body `{"minutes": N}` for a temporary block (temp_blocked +
    `temp_block_until`, the same fields `threat_service.apply_response` uses).
  - Validate `ip` with `ipaddress`: it currently accepts any string.
  - Refuse LAN gateway IPs (enhancement 15) and trusted IPs with a 422 that says why. Blocking
    192.168.0.1 would cut off every LAN device that uses a public hostname.
  - Private IPs that aren't the gateway or trusted may be blocked (a compromised internal host);
    the UI warns first.
- **`POST /api/waf/actors/{ip}/firewall-ban`** already refuses non-public addresses (`is_bannable`).
  No change.
- **Status lookup.** Add `GET /api/waf/actors/{ip}/status` (if no GET exists), returning
  `current_status`, `temp_block_until`, `threat_score` and `firewall_banned`. 404 or "monitored"
  when unknown.
- **`POST /api/waf/actors/{ip}/unblock`** 404s when no actor exists. That's fine: the card only
  offers Unblock when the status says blocked.

## Hover card (`ip-address.tsx`)

- **Status line** under the header: "Blocked until …", "Blocked permanently", "Firewall banned"
  or nothing. Fetched with the enrichment, through React Query keyed by IP, so it's shared across
  cards.
- **Actions row**, after Label and View traffic:
  - a **Block** dropdown (shadcn DropdownMenu) with 24 hours, 7 days and Permanently;
  - **Firewall ban** for public IPs only;
  - **Unblock** when blocked.
- **Confirmation dialog** for every action (the existing `ConfirmDialogProvider`), naming the IP
  and the effect. For private IPs, add a warning that this blocks an address on your own network.
- **After an action:** invalidate the status query and the threat-actor lists. Toast the result.
- **Admin only:** the endpoints need an admin, so hide the actions for non-admins.

## Notes

- Enforcement: the Lua blocklist reloads every 60 s and the endpoints call `_notify_nginx_reload`,
  so a block applies within about a minute. Since v2026.12.17.1014 it applies on every host, not
  only hosts with "block exploits" on.
- Auto-ban for AI agents already exists (Settings › AI-agent detection › Auto-ban: score,
  observation window, action, allowlist; off by default). General WAF auto-response uses
  `ThreatThreshold` (Rules › thresholds), and none are configured in production.

## What shipped (2026-12-17)

- **Card:** a status line, a Block menu (24 hours, 7 days, permanently), Firewall ban for public
  IPs, and Unblock, which also removes the IP from the firewalls it was pushed to.
  - Every action asks for confirmation and warns before blocking a private address.
  - Admins only.
  - Gateway and trusted IPs can't be blocked: the card shows why instead.
- **Backend:**
  - `GET /api/waf/actors/{ip}/status`;
  - `POST /actors/{ip}/block` takes an optional `{"minutes": N}`, validates the IP and refuses
    gateway and trusted IPs with a 422.
- **Coverage:** most of the listed places already used `IpAddress`. Converted now: the host
  report's top visitors and attackers, Known IPs, the agent-detection honeytokens, the API keys'
  last-used IP, and the traffic client drill-down.
- **Left as plain text, on purpose:**
  - the traffic top-client lists (each row is already a button);
  - headings that name the IP of the view you're on;
  - settings values (trusted IP chips, access lists) and form inputs.

## Follow-up: blocked marker and phones (2026-12-18)

- **Blocked IPs are marked wherever they appear.** `GET /api/waf/blocked-ips` (any signed-in user)
  lists every IP blocked right now (expired temporary blocks left out). The UI fetches it once per
  page (`useBlockedIpMap`, 60 s) and `IpAddress` shows a red **Blocked** or **FW banned** pill beside
  the address, with the end time in its tooltip. A block, ban or unblock from the card or the Threats
  page refreshes it.
- **The card works on phones.** A hover card never opens on a touch screen. Where the device has no
  hovering pointer (`useCanHover`), tapping an address opens the same card as a sheet from the bottom
  of the screen, with the same block, firewall ban, unblock, label and traffic actions. Tested in an
  emulated iPhone: the tap opens the sheet without triggering the row's own click, Block › 24 hours ›
  confirm sends the block, and the page stays usable afterwards.
- The Agent Detection table showed the country badge twice; the duplicate is gone, and its
  history marker now reads "auto-banned" so it isn't confused with the live pill.
