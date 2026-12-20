---
title: Security
excerpt: Web Application Firewall, threat response, GeoIP blocking, and more
---

In the sidebar, **Security** shows what is happening (the Security page, Threats, AI Agents) and **Protection** what you have set up to stop it (Rules, Access Control, Known IPs, Firewalls).

Ghostwire Proxy includes a comprehensive security stack that operates at the proxy layer. All security features are implemented in Lua and execute inside OpenResty before requests reach your upstream services.

![WAF Rules](../_img/waf.png)

## In This Section

- [Security Overview](./security-overview.md) — Every attack, what it got, and how each defence responded
- [Web Application Firewall](./waf.md) — Regex-based request filtering for SQLi, XSS, and more
- [Threat Response](./threats.md) — Automated IP scoring with tiered escalation
- [Firewall Integration](./firewalls.md) — Push blocked IPs to UniFi, MikroTik or Cloudflare
- [GeoIP Blocking](./geoip.md) — Country-level allow/deny lists
- [Banned Networks](./network-bans.md) — Ban a whole network (ASN), in the proxy and at Cloudflare
- [Honeypot Traps](./honeypot.md) — Detect attackers scanning for common paths
- [Rate Limiting](./rate-limits.md) — Per-host request throttling
- [Access Lists](./access-lists.md) — IP whitelists and blacklists
- [Authentication Walls](./auth-walls.md) — Protect services behind login gates
- [Security Presets](./presets.md) — One-click best-practice configurations
