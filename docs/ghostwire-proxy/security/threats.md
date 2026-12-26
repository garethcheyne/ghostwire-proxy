---
title: Threat Response
excerpt: Automated IP threat scoring with tiered escalation from monitoring to firewall banning
---

> Navigate to **Security → Threats** to view threat tracking, events, actors, honeypot traps, and hits.

The threat response system tracks malicious IP addresses, accumulates threat scores based on security events, and automatically escalates responses from monitoring through to permanent firewall bans.

![Threats](../_img/threats.png)

## How It Works

When the WAF, honeypot, or other security features detect malicious activity, the source IP receives threat score points. As the cumulative score crosses configurable thresholds, the response automatically escalates.

## Escalation Levels

| Level | Description |
|-------|-------------|
| :badge[Monitored]{info} | IP is being tracked, no action taken |
| :badge[Warned]{warning} | Score crossed warning threshold, logged as alert |
| :badge[Temp Blocked]{warning} | Requests rejected for a configurable duration |
| :badge[Perm Blocked]{error} | All requests permanently rejected |
| :badge[Firewall Banned]{error} | IP pushed to network firewall for edge blocking |

## Threat Events Tab

The events tab shows a real-time feed of all security events:

| Column | Description |
|--------|-------------|
| **Timestamp** | When the event occurred |
| **IP Address** | Source IP of the attacker |
| **Category** | Attack type (SQLi, XSS, scanner, etc.) |
| **Severity** | critical, high, medium, or low |
| **Matched Rule** | The WAF or honeypot rule that triggered |
| **Matched Content** | The payload or pattern that was detected |
| **Action** | What action was taken |
| **Country** | GeoIP country of origin |

Use the filters to narrow down events by IP address, severity, or attack category.

## Threat Actors Tab

The threat actors tab shows unique IP addresses that have triggered security events:

| Column | Description |
|--------|-------------|
| **IP Address** | The tracked IP |
| **Threat Score** | Cumulative threat score |
| **Status** | Current escalation level |
| **Total Events** | Number of events from this IP |
| **Country** | GeoIP country of origin |
| **Last Seen** | When this IP was last active |

### Manual Escalation

Administrators can manually promote an IP's status (e.g., from monitored to permanently blocked) or remove an IP from tracking entirely.

Unblocking an IP also sets its score back to 0, and its earlier events stop counting towards the thresholds, so the visitor's next hit does not block them again. The events stay in the history.

### IP Intelligence

Click on a threat actor to view detailed intelligence:

- Reverse DNS lookup
- Abuse report history
- ISP / organization
- Event history for this IP

## Configuring Thresholds

Threat score thresholds are configurable in Settings. Each severity level contributes different points:

| Severity | Points |
|----------|--------|
| Critical | 100 |
| High | 50 |
| Medium | 25 |
| Low | 10 |

When an IP's cumulative score crosses a threshold, the next escalation level is triggered automatically. The score halves for every 24 hours without a new event.

### Shared addresses are never blocked automatically

Some addresses carry many unrelated people at once: the exits of **Cloudflare WARP** and **iCloud Private Relay** (`104.28.0.0/16`, `2a09:bac0::/29`). Scanners like them because they get a fresh address every few requests, so blocking the one they just used stops nothing, while real visitors on the same exit, iPhone users with Private Relay among them, would be locked out, and a firewall ban would put the address on your Cloudflare list too.

Events from these ranges are still recorded and scored, and the WAF and Cloudflare still refuse every bad request, but the automatic response stops at **Warned**. You can still block or ban one of these addresses by hand. Your LAN gateway is skipped entirely, see [Honeypot](./honeypot.md).

## Integration with Firewalls

At the highest escalation level, blocked IPs can be automatically pushed to your network firewalls for edge-level blocking. See [Firewall Integration](./firewalls.md) for configuration details.
