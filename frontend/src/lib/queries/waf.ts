'use client'

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import api from '@/lib/api'
import { wafKeys } from './keys'

export interface WafRule {
  id: string
  name: string
  category: string
  enabled: boolean
  proxy_host_id?: string | null
  pattern?: string
  action?: string
  severity?: string
  description?: string | null
  created_at?: string
  updated_at?: string
}

/** A row of GET /api/waf/events (ThreatEventResponse). */
export interface WafEvent {
  id: string
  proxy_host_id: string | null
  client_ip: string
  rule_id: string | null
  rule_name: string | null
  category: string
  severity: string
  action_taken: string
  request_method: string | null
  request_uri: string | null
  matched_payload: string | null
  user_agent: string | null
  host: string | null
  timestamp: string
}

export interface WafEventFilters {
  category?: string
  severity?: string
  /** Exact match (the API compares with =). */
  client_ip?: string
  skip?: number
  /** At most 200 (the API's cap). */
  limit?: number
}

export function useWafRules(params: { category?: string; enabled?: boolean; proxy_host_id?: string } = {}) {
  return useQuery({
    queryKey: wafKeys.rules(),
    queryFn: async () => {
      const response = await api.get<WafRule[]>('/api/waf/rules', { params })
      return response.data
    },
    staleTime: 30_000,
  })
}

/**
 * Threat events, filtered and paged by the API (newest first). The API has no total count, so a
 * page shorter than `limit` is the last one.
 */
export function useWafEvents(params: WafEventFilters = {}, options: { enabled?: boolean } = {}) {
  // Leave out empty filters so equal filters share one cache entry.
  const clean = Object.fromEntries(
    Object.entries(params).filter(([, v]) => v !== undefined && v !== '')
  ) as WafEventFilters
  return useQuery({
    queryKey: wafKeys.events(clean as Record<string, unknown>),
    queryFn: async () => {
      const response = await api.get<WafEvent[]>('/api/waf/events', { params: clean })
      return response.data
    },
    enabled: options.enabled ?? true,
    staleTime: 15_000,
    // Keep the current rows on screen while the next page or filter loads.
    placeholderData: keepPreviousData,
  })
}

/** GET /api/waf/actors/{ip}/status. */
export type ActorStatus = 'monitored' | 'warned' | 'temp_blocked' | 'perm_blocked' | 'firewall_banned'

export interface IpBlockStatus {
  ip: string
  /** False when the IP has no threat-actor row yet (then it reports as monitored, score 0). */
  known: boolean
  current_status: ActorStatus
  /** UTC ISO time a temporary block ends; null otherwise. */
  temp_block_until: string | null
  threat_score: number
  is_private: boolean
  is_lan_gateway: boolean
  is_trusted: boolean
  can_block: boolean
  can_firewall_ban: boolean
  /** One sentence saying why, when can_block is false. */
  reason_cannot_block: string | null
}

/** Statuses the card offers Unblock for. */
export const BLOCKED_STATUSES: ActorStatus[] = ['temp_blocked', 'perm_blocked', 'firewall_banned']

/**
 * An IP's block status, shared by every hover card for that address. Asked for only while a card
 * is open (`enabled`), like the enrichment beside it.
 */
export function useIpBlockStatus(ip: string, enabled: boolean) {
  return useQuery({
    queryKey: wafKeys.actorStatus(ip),
    queryFn: async () =>
      (await api.get<IpBlockStatus>(`/api/waf/actors/${encodeURIComponent(ip)}/status`)).data,
    enabled: enabled && Boolean(ip),
    staleTime: 30_000,
    retry: false,
  })
}

/** A row of GET /api/waf/blocked-ips. */
export interface BlockedIp {
  ip: string
  status: Extract<ActorStatus, 'temp_blocked' | 'perm_blocked' | 'firewall_banned'>
  /** UTC ISO time a temporary block ends; null otherwise. */
  until: string | null
}

/**
 * Every IP blocked right now, as a lookup map. One shared, cached request for the whole page, so
 * every address on screen can show whether it is blocked without a request per row.
 */
export function useBlockedIpMap() {
  const { data } = useQuery({
    queryKey: wafKeys.blockedIps(),
    queryFn: async (): Promise<Record<string, BlockedIp>> => {
      const response = await api.get<BlockedIp[]>('/api/waf/blocked-ips')
      return Object.fromEntries(response.data.map((b) => [b.ip, b]))
    },
    staleTime: 60_000,
    retry: false,
  })
  return data ?? EMPTY_BLOCKED
}

const EMPTY_BLOCKED: Record<string, BlockedIp> = {}

/** GET /api/waf/attack-status. */
export interface AttackStatus {
  /** attack: threat events reached the under-attack rate in the last 5 minutes.
   *  suspected: an AI agent was seen in the last 30 minutes and isn't blocked. */
  level: 'attack' | 'suspected' | 'none'
  attack: {
    peak_events_per_minute: number
    peak_at: string | null
    category: string
    /** The category in words ("SQL injection"). */
    category_text: string
    source_ips: string[]
  } | null
  /** Up to 5, confirmed first. */
  agents: {
    ip: string
    verdict: 'suspected' | 'confirmed'
    score: number
    host: string | null
    country_code: string | null
    last_seen: string | null
    /** On the never-ban list: the operator's own test runner. */
    allowlisted: boolean
  }[]
  agent_count: number
}

/** Is there an attack right now? Asked every 30 seconds while the page is in view. */
export function useAttackStatus() {
  return useQuery({
    queryKey: wafKeys.attackStatus(),
    queryFn: async () => (await api.get<AttackStatus>('/api/waf/attack-status')).data,
    refetchInterval: 30_000,
    staleTime: 15_000,
    retry: false,
  })
}
