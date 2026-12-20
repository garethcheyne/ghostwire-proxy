---
title: Security Overview
excerpt: Every attack on your sites, what it got, and how each defence responded
---

> Navigate to **Security → Security**. The home dashboard's security tiles open it too.

The Security page answers three questions: what attacked my sites, did any of it get through, and did every defence act in time?

Pick the period at the top right (24h, 7d or 30d). The **Attacks** tab is the report; **Trends & history** has the charts that used to be on Analytics → Security (severity, attack types by host, recent events, the 401/403 monitor and the threat map).

## Summary

| Tile | Meaning |
|------|---------|
| **Attacks** | Bursts of threat events from one IP (see below), and how many IPs they came from |
| **Reached your apps** | Attack requests the proxy passed to a backend. Red when there are any |
| **Refused by the proxy** | Requests the proxy refused itself (403, 401, 429, or a dropped connection), plus how many attackers were answered with decoy pages |
| **New bans** | IPs blocked by the proxy in the period, and how many of those were sent to your firewalls |

## Defence layers

One row per layer: the proxy's own block list, then each [firewall](./firewalls.md) (a router, or the Cloudflare WAF).

- **Banned**: IPs on that layer now.
- **Waiting**: bans not on it yet. *Failing* ones have an error, shown under **State** (for example an expired API token).
- **Typical delay**: the median time from Ghostwire banning an IP to that firewall having it. The proxy reloads its own block list once a minute.

## Attacks

An attack is one IP's threat events with no gap of more than 30 minutes between them. Minor ones (a few low-severity events that nothing blocked, such as an AI agent only suspected) are hidden until you turn on **Include minor**.

For each attack the list shows when it started and how long it lasted, the attacker's network (ASN) and country, what it went for, and what its requests got:

| Outcome | Meaning |
|---------|---------|
| **Reached your apps** | Passed to a backend |
| **Got a decoy** | Answered by the proxy itself with a fake page (AI-agent decoy or honeypot trap) |
| **Blocked** | Refused by the proxy |
| **Other** | Anything else the proxy answered itself, such as a redirect to HTTPS |

**Defences** shows how long after the first event each layer acted: the proxy, then each firewall.

Select an attack to open its timeline: requests over time by outcome, when each defence acted, the paths it asked for and what each got, the rules it set off, and who it was (network, reverse DNS, AbuseIPDB score, user agents). If requests reached your apps *after* Ghostwire had decided to block the IP, the timeline says how many.

## Below the list

- **Threat events** over the period: blocked, deceived and only logged.
- **Attack types**, **Networks attacking**, **Countries** and **Most targeted sites**.
- **AI agents and traps**: agents suspected and confirmed, honeypot hits, and honeytokens an attacker tried to use.
- **401/403 and failed sign-ins** (when there were any): refused and unauthenticated requests, and failed admin and auth-wall logins.

Nothing here is stored separately: the page is worked out from the threat events and the traffic log, so it covers everything those still hold (see the retention settings).
