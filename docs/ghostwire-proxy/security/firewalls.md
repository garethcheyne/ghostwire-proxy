---
title: Firewall Integration
excerpt: Push blocked IPs to UniFi, MikroTik or Cloudflare, so attackers are stopped before the proxy
---

Firewall integration allows Ghostwire Proxy to push permanently blocked IPs to your network firewalls, blocking malicious traffic at the network edge before it reaches the proxy.

![Firewalls](../_img/firewalls.png)

## Supported Firewalls

| Firewall | Method | Status |
|----------|--------|--------|
| **Ubiquiti UniFi** | Controller API | :badge[Supported]{success} |
| **MikroTik RouterOS** | REST API | :badge[Supported]{success} |
| **Cloudflare** | Account IP list + WAF custom rule | :badge[Supported]{success} |
| **pfSense / OPNsense** | — | :badge[Planned]{info} |

## Adding a Firewall Connector

### UniFi Configuration

| Field | Description |
|-------|-------------|
| **Name** | Descriptive connector name |
| **Host** | UniFi Controller hostname or IP |
| **Port** | Controller port (default: 443) |
| **Username** | Controller admin username |
| **Password** | Controller admin password |
| **Site ID** | Site name for multi-site installations (default: `default`) |

### MikroTik Configuration

| Field | Description |
|-------|-------------|
| **Name** | Descriptive connector name |
| **Host** | RouterOS hostname or IP |
| **Port** | REST API port (default: 443) |
| **Username** | RouterOS admin username |
| **Password** | RouterOS admin password |
| **Address List** | Name of the address list for blocked IPs (e.g., `ghostwire-blocklist`) |

### Cloudflare

Bans go into an account-level IP list, and a WAF custom rule called **Ghostwire Block** in every zone the token can see blocks anything on it. Visitors to a proxied site are stopped at Cloudflare's edge; the router only ever sees Cloudflare's addresses for them. The rule also carries the [banned networks](./network-bans.md).

| Field | Description |
|-------|-------------|
| **Name** | Descriptive connector name |
| **API token** | Leave empty to use the Cloudflare DNS provider's token |
| **List name** | The account IP list (default `ghostwire_block`) |
| **Block scanner probes at Cloudflare** | On by default: the rule also blocks paths no site serves (see below) |
| **Extra paths** | Your own probe paths, one per line |
| **Ban the scanners Cloudflare blocks** | On by default: Cloudflare's blocks of those paths are recorded as threats |

The token needs **Zone → Zone → Read**, **Zone → Zone WAF → Edit** and **Account → Account Filter Lists → Edit**. Add **Zone → Analytics → Read** so Ghostwire can ban the scanners the rule blocks; the connector's **Test** tells you when it's missing.

The Free plan allows five custom rules. If one is already described as **Ghostwire Block**, it is adopted: the list check is added to its expression with `or`, and whatever it already blocked stays. IPv6 addresses are banned as their /64.

#### Scanner probes

Scanners send every site they find a list of paths that would leak secrets if a server served them: `/.env`, `/api/.env`, `/backend/.env.production`, `/.git/config` and so on. With **Block scanner probes at Cloudflare** on, the Ghostwire Block rule refuses them at Cloudflare's edge for every site in your zones, so they never reach your server. The built-in list:

| Match | Paths |
|-------|-------|
| Anywhere in the path | `/.env` (so `.env.local`, `.env.production` too), `/.git/`, `/.svn/`, `/.hg/`, `/.aws/`, `/.ssh/` |
| Exactly | `/.ds_store`, `/.htpasswd`, `/.npmrc`, `/.dockercfg`, `/.docker/config.json`, `/id_rsa`, `/id_ed25519`, `/backup.sql`, `/dump.sql`, `/database.sql`, `/db.sql`, `/wp-config.php.bak`, `/wp-config.php~`, `/actuator/env`, `/actuator/heapdump`, `/debug/vars`, `/phpinfo.php` |

Matching ignores case. Add your own under **Extra paths**, one per line:

- `/wp-admin/` (ends in `/`): everything under it
- `*/.bak` (starts with `*`): anywhere in a path
- `/xmlrpc.php`: that exact path

> [!WARNING]
> Extra paths apply to every site in every zone the token can see. Only add WordPress or admin paths if none of your sites use them.

A scanner stopped at Cloudflare never reaches the honeypot, so on its own it would never be banned; it would go on trying paths until one got through. With **Ban the scanners Cloudflare blocks** on, Ghostwire reads the rule's blocks back from Cloudflare every 5 minutes and records each probe as a high-severity **Blocked at Cloudflare** threat event. The usual [thresholds](./threats.md) then block the IP and finally ban it, which puts it on the Cloudflare list as well. At most five events are recorded per IP per read, a request blocked because its IP or network was already banned isn't counted, and trusted and private addresses are skipped.

Ghostwire writes its parts of the rule after the list check, `(ip.src in $ghostwire_block) or (<banned networks>) or (<probe paths>)`, and rewrites them when you change the settings. Conditions an adopted rule had before are kept.

> [!IMPORTANT]
> Credentials are encrypted at rest using the `ENCRYPTION_KEY` from your environment configuration.

## Test Connectivity

After configuring a connector, click the **Test** button to verify:
- Network reachability
- Authentication credentials
- API permissions

## Blocklist Management

The firewall blocklist tab shows all IPs currently blocked at the firewall level:

| Column | Description |
|--------|-------------|
| **IP Address** | The blocked IP |
| **Added** | When the IP was pushed to the firewall |
| **Expiry** | When the block expires (if temporary) |
| **Status** | Sync status (synced, pending, failed) |

### Manual Management

- **Remove** — Delete an IP from the firewall blocklist
- **Expire** — Set an expiration time on an existing block
- **Sync Status** — View last push time and any errors per connector

## How It Works

When the [threat response system](./threats.md) escalates an IP to the **firewall_banned** level:

1. The IP is queued for firewall push
2. For each enabled connector, Ghostwire Proxy calls the firewall API
3. The IP is added to a firewall rule (UniFi) or address list (MikroTik)
4. Traffic from the IP is dropped at the network edge

This means the proxy never even sees the traffic, reducing load and improving security.
