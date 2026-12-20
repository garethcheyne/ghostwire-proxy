---
title: Banned Networks
excerpt: Ban every address an autonomous system (ASN) announces, in the proxy and at Cloudflare's edge
---

> Navigate to **Protection → Rules** and select the **Networks** tab.

An IP ban stops one scanner. Scanners on the big clouds come back from a neighbouring address a few minutes later, so banning them one at a time never ends. A network ban blocks the whole network instead: every address its **autonomous system** (identified by an ASN, such as `AS396982` for Google Cloud) announces.

## Where a Ban Applies

| Where | How | When |
|-------|-----|------|
| **Proxy** | Each request's ASN is looked up in the DB-IP ASN database; a banned one gets a plain 403, on every host | Within a minute |
| **Cloudflare** | The [Cloudflare firewall](./firewalls.md#cloudflare)'s **Ghostwire Block** rule gets `ip.src.asnum in {...}`, so the visitor is stopped at the edge | Within a minute |
| **Router firewalls** (UniFi, MikroTik) | Not used | — |

Router firewalls are left out on purpose: a cloud's network announces thousands of address ranges, more than a router's list holds.

On Cloudflare, Ghostwire writes its `ip.src.asnum` condition straight after the rule's list check (`ip.src in $ghostwire_block`) and only ever changes what comes after that check. If you adopted an existing **Ghostwire Block** rule that already matched networks of its own, those conditions sit before the check and are left as they are; don't add your own conditions after it. A Cloudflare rule's expression is limited in length, so at most 300 networks can be banned.

The tab's **Where bans apply** table shows each one's state. The ASN database (DB-IP's free *IP to ASN Lite*, CC BY 4.0) is downloaded with the country database and refreshed monthly; until the first download finishes the proxy can't enforce network bans.

Requests from trusted IPs (**Settings**) and the LAN gateway are never refused.

## Banning a Network

Banning and unbanning need an admin; other users see the list. Type an AS number (`396982` or `AS396982`) or an IP address on that network (an address range such as `203.0.113.0/24` isn't accepted). The form shows the network's name and how many attackers Ghostwire has seen from it, then **Ban network** bans it. A reason is optional and kept with the ban.

From the [Security Overview](./security-overview.md), an attack's **Who** panel has **Ban this network**, which opens the form filled in.

### Suggested

Networks that three or more blocked attackers came from in the last 30 days, and that aren't banned yet, are listed under **Suggested**, each with a **Ban** button.

### Refused Bans

A ban that would cut off your own access is refused, with the reason:

- a reserved or private AS number;
- the network you are connected from;
- a network an admin signed in from in the last 30 days;
- a network that holds a Known IP marked trusted (**Protection → Known IPs**), or an address on the trusted IP list (**Settings**).

> [!WARNING]
> A network ban is broad: it also blocks any real visitor on that network. Big clouds (Google Cloud, AWS, Azure, DigitalOcean) rarely send real visitors, but residential and mobile networks always do.

## Unbanning

The bin icon on a banned network removes the ban. The proxy and Cloudflare let it through again within a minute, apart from addresses that are banned on their own.

Bans and unbans are recorded in the audit log.
