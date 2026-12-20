'use client'

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import api from '@/lib/api'
import { formatDateTime } from '@/lib/utils'
import { securityKeys } from './keys'

export type SecurityPeriod = '24h' | '7d' | '30d'
/** What one attack request got: a backend, a decoy page, a refusal, or something else. */
export type Outcome = 'reached_app' | 'decoy' | 'blocked' | 'other'

export interface FirewallPush {
  firewall: string
  type: string
  status: string
  pushed_at: string | null
}

export interface Incident {
  ip: string
  started: string
  ended: string
  events: number
  categories: string[]
  hosts: string[]
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  significant: boolean
  requests: number
  reached_app: number
  decoy: number
  blocked: number
  other: number
  first_blocked_at: string | null
  status: string | null
  score: number | null
  block_decided_at: string | null
  firewall_banned_at: string | null
  firewalls: FirewallPush[]
  country_code: string | null
  country_name: string | null
  asn: string | null
  as_name: string | null
}

export interface IncidentDetail {
  ip: string
  start: string
  end: string
  bucket_seconds: number
  series: { bucket: string; outcome: Outcome; requests: number }[]
  totals: Record<Outcome, number>
  paths: { path: string; outcome: Outcome; requests: number; statuses: number[]; hosts: (string | null)[] }[]
  events: {
    category: string | null
    rule_name: string | null
    severity: string | null
    action_taken: string | null
    events: number
    first_at: string
  }[]
  user_agents: string[]
  status: string | null
  score: number | null
  block_decided_at: string | null
  first_blocked_at: string | null
  reached_app_after_block_decided: number
  firewall_banned_at: string | null
  firewalls: FirewallPush[]
  country_code: string | null
  country_name: string | null
  asn: string | null
  as_name: string | null
  abuse_score: number | null
  is_datacenter: boolean | null
  reverse_dns: string | null
}

export interface FirewallHealth {
  id: string
  name: string
  type: string
  enabled: boolean
  last_sync_at: string | null
  pushed: number
  pending: number
  failing: number
  last_error: string | null
  median_push_seconds: number | null
}

export interface SecurityOverview {
  period: SecurityPeriod
  incidents: number
  incidents_all: number
  attacking_ips: number
  attack_requests: number
  attack_requests_reached_app: number
  attack_requests_decoyed: number
  requests_blocked: number
  blocks_new: number
  firewall_bans_new: number
  actors: { temp_blocked: number; perm_blocked: number; firewall_banned: number }
  firewalls: FirewallHealth[]
  countries: { code: string; name: string | null; events: number; ips: number }[]
  networks: { asn: string; name: string | null; events: number; ips: number }[]
  categories: { category: string; events: number; blocked: number }[]
  targets: { host: string; events: number; ips: number }[]
  timeline: { bucket: string; blocked: number; deceived: number; logged: number }[]
  agents: { suspected: number; confirmed: number; honeypot_hits: number; honeytokens_used: number }
}

export function useSecurityOverview(period: SecurityPeriod) {
  return useQuery({
    queryKey: securityKeys.overview(period),
    queryFn: async () => (await api.get<SecurityOverview>('/api/security/overview', { params: { period } })).data,
    staleTime: 30_000,
    refetchInterval: 60_000,
  })
}

export function useIncidents(params: { period: SecurityPeriod; significant: boolean; skip: number; limit: number }) {
  return useQuery({
    queryKey: securityKeys.incidents(params),
    queryFn: async () =>
      (await api.get<{ total: number; all_total: number; items: Incident[] }>('/api/security/incidents', { params }))
        .data,
    staleTime: 30_000,
    refetchInterval: 60_000,
    placeholderData: keepPreviousData,
  })
}

export function useIncidentDetail(incident: Pick<Incident, 'ip' | 'started' | 'ended'> | null) {
  return useQuery({
    queryKey: securityKeys.incident(incident?.ip ?? '', incident?.started ?? '', incident?.ended ?? ''),
    queryFn: async () =>
      (
        await api.get<IncidentDetail>('/api/security/incidents/detail', {
          params: { ip: incident!.ip, start: incident!.started, end: incident!.ended },
        })
      ).data,
    enabled: incident !== null,
    staleTime: 60_000,
  })
}

/** Outcome names and colours, shared by the list, the detail and their charts. */
export const OUTCOMES: Record<Outcome, { label: string; text: string; fill: string }> = {
  reached_app: { label: 'Reached your apps', text: 'text-red-600 dark:text-red-400', fill: '#ef4444' },
  decoy: { label: 'Got a decoy', text: 'text-purple-700 dark:text-purple-400', fill: '#a855f7' },
  blocked: { label: 'Blocked', text: 'text-green-600 dark:text-green-400', fill: '#22c55e' },
  other: { label: 'Other', text: 'text-muted-foreground', fill: '#94a3b8' },
}

/** "4 s", "12 min", "3 h 5 min": how long after the attack started something happened. */
export function formatAfter(from: string, to: string | null): string | null {
  if (!to) return null
  const s = Math.round((new Date(to).getTime() - new Date(from).getTime()) / 1000)
  return formatSeconds(s)
}

/** When `to` happened relative to `from`: "+3 s", or "2 h 5 min before" when it came first (an IP
 *  that was already blocked, or already on a firewall, before this attack started). */
export function formatOffset(from: string, to: string | null): string | null {
  if (!to) return null
  const s = Math.round((new Date(to).getTime() - new Date(from).getTime()) / 1000)
  return s < 0 ? `${formatSeconds(-s)} before` : `+${formatSeconds(s)}`
}

/** "Dec 21, 2026, 12:01 AM – 12:09 AM", with the date once when both ends fall on the same day. */
export function formatRange(from: string, to: string): string {
  const a = new Date(from)
  const b = new Date(to)
  const end = a.toDateString() === b.toDateString()
    ? b.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })
    : formatDateTime(to)
  return `${formatDateTime(from)} – ${end}`
}

export function formatSeconds(s: number): string {
  const sign = s < 0 ? '−' : ''
  s = Math.abs(s)
  if (s < 90) return `${sign}${s} s`
  if (s < 5400) return `${sign}${Math.round(s / 60)} min`
  const h = Math.floor(s / 3600)
  return `${sign}${h} h ${Math.round((s - h * 3600) / 60)} min`
}
