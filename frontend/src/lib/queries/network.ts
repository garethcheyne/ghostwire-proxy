'use client'

import { useMemo } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@/lib/api'
import { analyticsKeys, networkKeys, trafficKeys } from './keys'

/** GET/PUT /api/settings/network. */
export interface NetworkSettings {
  /** IPs or CIDRs of the router that stands in for LAN devices (NAT loopback). */
  lan_gateway_ips: string[]
  /**
   * Offered to admins (null otherwise): this server's default gateway ("host_gateway") when it
   * isn't in the list yet, else the busiest private client IP of the last hour ("traffic").
   */
  suggestion: { ip: string; requests: number; source?: 'host_gateway' | 'traffic' } | null
  /** This server's default gateway, as the install/upgrade scripts found it; null when unknown. */
  host_gateway?: string | null
  /** PUT only: addresses taken off Trusted IPs because they are now LAN gateways. */
  removed_from_trusted?: string[]
}

/**
 * The network settings, fetched once and shared app-wide: every IpAddress reads the gateway list
 * from here to label the router's address, so it has to cost one request, not one per row.
 */
export function useNetworkSettings(options: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: networkKeys.settings(),
    queryFn: async () => (await api.get<NetworkSettings>('/api/settings/network')).data,
    staleTime: 10 * 60_000,
    // An older API without the endpoint answers 404; don't ask again for every IP that mounts.
    retry: false,
    retryOnMount: false,
    enabled: options.enabled ?? true,
  })
}

export function useSaveNetworkSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: async (lanGatewayIps: string[]) =>
      (await api.put<NetworkSettings>('/api/settings/network', { lan_gateway_ips: lanGatewayIps })).data,
    onSuccess: (data) => {
      queryClient.setQueryData(networkKeys.settings(), data)
      // What counts as internal changed, so every traffic and analytics figure may have too.
      queryClient.invalidateQueries({ queryKey: trafficKeys.all })
      queryClient.invalidateQueries({ queryKey: analyticsKeys.all })
    },
  })
}

/** True when `ip` is one of the configured LAN gateway addresses (or inside one of its CIDRs). */
export function useIsLanGateway(ip: string): boolean {
  const { data } = useNetworkSettings()
  const list = data?.lan_gateway_ips
  return useMemo(() => (list?.length ? list.some((entry) => ipInNetwork(ip, entry)) : false), [ip, list])
}

// ─── Address matching ────────────────────────────────────────────────────────

/** An address as 16-bit words (2 for IPv4, 8 for IPv6), or null when it isn't one. */
function parseIp(raw: string): { v: 4 | 6; words: number[] } | null {
  const ip = raw.trim().toLowerCase()
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip)
  if (v4) {
    const b = v4.slice(1).map(Number)
    if (b.some((n) => n > 255)) return null
    return { v: 4, words: [(b[0] << 8) | b[1], (b[2] << 8) | b[3]] }
  }
  if (!ip.includes(':')) return null
  let text = ip.split('%')[0]
  // An embedded IPv4 tail (::ffff:192.168.0.1) becomes two words.
  const tail = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(text)
  if (tail) {
    const t = parseIp(tail[1])
    if (!t) return null
    text = text.slice(0, -tail[1].length) + t.words.map((w) => w.toString(16)).join(':')
  }
  const halves = text.split('::')
  if (halves.length > 2) return null
  const part = (s: string) => (s ? s.split(':') : [])
  const head = part(halves[0])
  const rest = halves.length === 2 ? part(halves[1]) : []
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null
  const groups = [...head, ...Array(fill).fill('0'), ...rest]
  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null
  return { v: 6, words: groups.map((g) => parseInt(g, 16)) }
}

/** Whether `ip` equals `entry` (an address) or lies inside it (a CIDR). */
export function ipInNetwork(ip: string, entry: string): boolean {
  const [base, prefixText] = entry.trim().split('/')
  const a = parseIp(ip)
  const n = parseIp(base)
  if (!a || !n || a.v !== n.v) return false
  const bits = a.words.length * 16
  const prefix = prefixText === undefined ? bits : Number(prefixText)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return false
  for (let i = 0, left = prefix; left > 0; i++, left -= 16) {
    const take = Math.min(16, left)
    const mask = (0xffff << (16 - take)) & 0xffff
    if ((a.words[i] & mask) !== (n.words[i] & mask)) return false
  }
  return true
}

/** A light check that a gateway entry looks like an IP or CIDR; the API has the final word. */
export function looksLikeIpOrCidr(entry: string): boolean {
  const [base, prefixText, extra] = entry.trim().split('/')
  if (extra !== undefined) return false
  const parsed = parseIp(base)
  if (!parsed) return false
  if (prefixText === undefined) return true
  if (!/^\d{1,3}$/.test(prefixText)) return false
  return Number(prefixText) <= (parsed.v === 4 ? 32 : 128)
}
