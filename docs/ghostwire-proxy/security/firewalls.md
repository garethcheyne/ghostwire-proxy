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

The token needs **Zone → Zone → Read**, **Zone → Zone WAF → Edit** and **Account → Account Filter Lists → Edit**.

The Free plan allows five custom rules. If one is already described as **Ghostwire Block**, it is adopted: the list check is added to its expression with `or`, and whatever it already blocked stays. IPv6 addresses are banned as their /64.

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
