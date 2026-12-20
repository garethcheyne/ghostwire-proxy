---
title: Domains & Origin Lock
excerpt: Say what fronts each domain (Cloudflare) once, and make its hosts refuse anyone who goes around it
---

When a site is behind a CDN such as Cloudflare, visitors reach Cloudflare and Cloudflare reaches you. Anyone who learns your server's own IP address can skip Cloudflare and connect straight to it, past Cloudflare's firewall and rate limits. **Origin lock** closes that: a locked host only accepts connections from its CDN's edge.

## Per host

Hosts → Edit → **Advanced** → **Visitor IP Source & Origin Lock**:

| Setting | What it does |
|---------|--------------|
| **Front-facing CDN / WAF** | Which service sits in front of the host. Decides which header carries the real visitor IP (`CF-Connecting-IP` for Cloudflare), trusted only from that service's published address ranges. |
| **Only accept traffic from Cloudflare** | The origin lock. A connection that doesn't come from one of Cloudflare's edge addresses gets a 403 and is recorded as an **Origin bypass** threat event, so an address that keeps trying is temp-blocked and banned like any other attacker. |
| **Also allow the local network** | Private addresses (192.168.x, 10.x, 172.16–31.x, Docker) may still connect directly, for LAN access and health checks. On by default. |

The check uses the address that actually opened the connection, never a header, so it can't be faked. Let's Encrypt HTTP challenges (`/.well-known/acme-challenge/`) are always let through.

> [!WARNING]
> Only lock a host whose DNS record is **proxied** (orange cloud) in Cloudflare. A DNS-only record sends visitors straight to your server, and the lock refuses them. With a Cloudflare [DNS provider](./dns.md) connected, the form checks each name and warns you first.

Origin lock is available for Cloudflare today. The provider list is built so others (Imperva, Fastly, CloudFront, or your own list of addresses) can be added later.

## Per domain

**Domains** in the sidebar holds defaults for a whole domain, so you set them once instead of host by host:

- **New hosts** on the domain start with its defaults (you can still change them in the form).
- **Apply** updates every existing host on the domain that differs. Nothing is saved unless nginx accepts the new config.
- A host belongs to the most specific domain covering **all** its names: `x.lab.example.com` follows `lab.example.com` over `example.com`.
- Removing a domain's defaults leaves its hosts as they are.
- Leave out domains you don't control (a client's site whose DNS points straight at you): their hosts keep their own settings and are listed under **Hosts on no domain here**.

The page also shows how many Cloudflare edge ranges Ghostwire holds. They're fetched daily from Cloudflare (or with **Refresh now**), and nginx is updated automatically when they change, so a locked host never refuses a new Cloudflare address.
