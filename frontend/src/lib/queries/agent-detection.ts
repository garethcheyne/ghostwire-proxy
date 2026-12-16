'use client'

import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import api from '@/lib/api'
import { agentDetectionKeys } from './keys'

export interface AgentDetection {
  id: string
  client_ip: string
  verdict: 'suspected' | 'confirmed'
  score: number
  reasons: string | null
  request_count: number
  status_4xx_count: number
  distinct_paths: number
  ua_families: string | null
  user_agent: string | null
  host: string | null
  country_code: string | null
  country_name: string | null
  active_deception_applied: boolean
  /** When it was first confirmed (auto-ban's observation window starts here). */
  confirmed_at: string | null
  /** When auto-ban banned it. */
  banned_at: string | null
  first_seen: string
  last_seen: string
}

export interface AgentCapture {
  id: string
  client_ip: string
  request_method: string | null
  request_uri: string | null
  query_string: string | null
  request_headers: string | null
  request_body: string | null
  user_agent: string | null
  host: string | null
  score_at_capture: number | null
  verdict_at_capture: string | null
  reasons: string | null
  country_code: string | null
  country_name: string | null
  timestamp: string
}

export interface AgentHoneytoken {
  id: string
  token: string
  kind: string | null
  served_to_ip: string | null
  served_at: string | null
  host: string | null
  used: boolean
  used_at: string | null
  used_from_ip: string | null
  used_request_uri: string | null
}

export interface AgentDetectionStats {
  enabled: boolean
  active_deception: boolean
  total_detections: number
  confirmed: number
  suspected: number
  detections_today: number
  engaged: number
  honeytokens_served: number
  honeytokens_used: number
  top_agents: { ip: string; verdict: string; score: number; country: string | null; last_seen: string | null }[]
  recent: { ip: string; verdict: string; score: number; host: string | null; reasons: string[]; timestamp: string }[]
}

export interface AgentDetectionSettings {
  agentdef_enabled: boolean
  agentdef_active_deception: boolean
  agentdef_adversarial_payload: boolean
  agentdef_tarpit_ms: number
  agentdef_suspect_score: number
  agentdef_confirm_score: number
  agentdef_autoban_enabled: boolean
  agentdef_autoban_score: number
  agentdef_autoban_after_minutes: number
  agentdef_autoban_action: AutobanAction
  agentdef_autoban_minutes: number
  /** IPs and CIDR ranges never auto-banned, one per line (the API normalises it). */
  agentdef_allowlist: string
}

export type AutobanAction = 'temp_block' | 'perm_block' | 'firewall_ban'

export function useAgentDetectionStats() {
  return useQuery<AgentDetectionStats>({
    queryKey: agentDetectionKeys.stats(),
    queryFn: async () => (await api.get('/api/agent-detection/stats')).data,
    staleTime: 30_000,
    refetchInterval: 30_000,
  })
}

export function useAgentDetections(params: { verdict?: string; skip?: number; limit?: number } = {}) {
  return useQuery<AgentDetection[]>({
    queryKey: agentDetectionKeys.detections(params),
    queryFn: async () => (await api.get('/api/agent-detection/detections', { params })).data,
    staleTime: 15_000,
    refetchInterval: 30_000,
  })
}

export function useAgentCaptures(clientIp: string | null) {
  return useQuery<AgentCapture[]>({
    queryKey: agentDetectionKeys.captures({ clientIp }),
    queryFn: async () =>
      (await api.get('/api/agent-detection/captures', { params: { client_ip: clientIp, limit: 100 } })).data,
    enabled: !!clientIp,
    staleTime: 15_000,
  })
}

export function useAgentHoneytokens(params: { used?: boolean; limit?: number } = {}) {
  return useQuery<AgentHoneytoken[]>({
    queryKey: agentDetectionKeys.honeytokens(params),
    queryFn: async () => (await api.get('/api/agent-detection/honeytokens', { params })).data,
    staleTime: 15_000,
  })
}

export function useAgentDetectionSettings() {
  return useQuery<AgentDetectionSettings>({
    queryKey: agentDetectionKeys.settings(),
    queryFn: async () => (await api.get('/api/settings/agent-detection')).data,
    staleTime: 30_000,
  })
}

export function useSaveAgentDetectionSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (settings: AgentDetectionSettings) =>
      (await api.put('/api/settings/agent-detection', settings)).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: agentDetectionKeys.settings() })
      qc.invalidateQueries({ queryKey: agentDetectionKeys.stats() })
    },
  })
}
