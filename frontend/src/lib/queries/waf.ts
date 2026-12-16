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
