# 17 — Under-attack and suspected-attack alerts on the phone

**Severity:** High
**Status:** Done (2026-12-18)
**Answers:** "the PWA application should be warning me we are under attack or suspected attack"

## What was wrong

- **No device was subscribed.** Production had VAPID keys but no rows in `push_subscriptions`.
  Every push went nowhere, and the only way to subscribe was a button on the Notifications page.
- **AI agents never alerted.** A suspected or confirmed AI agent (Agent Detection) only became a
  threat event; nothing told the operator.
- **Threat pushes would have flooded the phone.** Every high or critical threat event sent its own
  push. Production had 7,035 of them on 2026-12-16 and 4,492 on 2026-12-17 (15–22 distinct IPs).
- **Opt-outs and other channels were skipped.** Threat and under-attack pushes ignored each
  user's per-type opt-outs and never reached email, Slack, Telegram or webhooks.
- **The under-attack limit was per worker.** Its 15-minute cooldown was a module variable, so each
  API worker kept its own.

## What shipped

`backend/app/services/attack_alerts.py` sends three alerts. Each one is a push with the user's
opt-outs applied, then goes to their other channels through `dispatch_alert(..., skip_push=True)`.

| Alert type | When | Limit |
|---|---|---|
| `under_attack` | Threat events across all sites reach 60 in a minute | Once every 15 minutes |
| `agent_detected` | An IP is first detected as an AI agent; again when it is confirmed | Once per IP per stage a day |
| `threat_detected` | A high or critical WAF or honeypot event (not `ai_agent`, which has its own) | Once per IP a day, and once every 15 minutes overall; the ones held back are counted into the next ("And 12 more attacking IPs since the last alert") |

- **Shared limits.** They are claimed in Redis (`SET NX EX`, keys `gwp:alert:*`), so every worker
  shares them. If Redis is down, each worker keeps them in memory instead.
- **Agent alerts.** They are sent from `/api/internal/agent-detect/event` after any auto-ban, so
  the alert can say "Auto-banned". An IP on the never-ban list is still announced, marked as such
  (it is usually the operator's own test runner).
- **Banner.** `GET /api/waf/attack-status` (any signed-in user, cached 10 s) feeds
  `AttackBanner`, under the header on every page. The UI asks every 30 seconds.
  - **Red:** a minute in the last 5 reached the under-attack rate. Shows the rate, the main
    attack type and the top sources.
  - **Amber:** AI agents seen in the last 30 minutes and not blocked, confirmed first.
  - Every address in it opens the IP card (a sheet on phones), so the attacker can be blocked
    from there.
  - Dismissing it hides it until something new appears.
- **Subscribe prompt.** `PushPrompt`, under the header:
  - Offers "Turn on alerts" until alerts are on or the user picks "Not now" (asked again in 14
    days). The permission request comes first inside the tap, as Safari requires.
  - On an iPhone in Safari, where web push needs the app installed, it explains how to add it to
    the Home Screen instead.
  - Where alerts are already on, it re-registers the device once a session, under the server's
    current key, so a restored or moved server doesn't silently lose the phone.
- **Service worker.** `public/sw.js` routes a tapped alert to the page its payload names (Threats
  or Agent Detection) and sets `renotify`, so a second alert of the same kind still buzzes.
- **Notifications page.** It lists the two new types, so each can be switched off per user.

Tests: `backend/tests/test_attack_alerts.py`.

## Same release: pages that were too wide on a phone

An audit of every dashboard page and tab at 390 px, using production data read-only, found
several kinds of problem:

- **Grids with no phone column count.** Grids like `grid lg:grid-cols-2` had nothing set below
  `lg`, so on a phone they made one auto-width column that long text stretched. They now start at
  `grid-cols-1`; desktop is unchanged.
- **Wide tables.** These now show their key columns on a phone and hide the rest below `md`. To
  allow that, `data-table.tsx` applies a column's `meta.className` to its header and cells.
  - Agent Detection: the signals and the other details move into the tapped-open row.
  - Threats (events and actors), Known IPs, Honeytokens: low-value columns are hidden.
- **Long text and rows that didn't wrap.** Long IPs, hosts, paths and header rows now wrap.

Results:

- No page scrolls sideways any more. Analytics › Traffic and › Security were the last two to be
  fixed.
- The Threats tables and the honeypot hit log still scroll inside the table, by about 100–150 px,
  because they carry row action buttons.

Also fixed: the Agent Detection table had a React key warning (the rows of each detection were
in an unkeyed fragment).

## Follow-up: no sideways movement on a phone, and the glass tab bar (2026-12-18)

A stricter second audit at 375 px and 430 px covered every route and tab, plus the dialogs, menus,
selects, IP sheets and expanded rows. It ended with nothing that moves sideways, anywhere.

- **Data tables:** every one becomes a list of cards on phones, with a label and value per field
  and the actions at the bottom (`data-table.tsx`).
- **Honeypot hit logs:** also cards on phones.
- **Threats tables at 1280 px:** they no longer scroll sideways.
- **IP chips:** they wrap instead of printing over the next column.
- **Dialogs:** they scroll inside instead of running off the screen.
- **Safety net:** the dashboard layout sets `max-md:overflow-x-hidden` on the page area, so a
  future mistake can't make a page pan sideways.

The phone tab bar is now the suite's floating glass bar (registry `app-shell`, suite commit
ba3c0c6). It folds to icons while the page scrolls down. Threats shows a count of the IPs
attacking right now.
