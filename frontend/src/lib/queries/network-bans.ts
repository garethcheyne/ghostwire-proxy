'use client'

import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@/lib/api'
import { toastError, toastSuccess } from '@/lib/toast'
import { networkBanKeys } from './keys'

/** Attackers seen from a network: IPs, how many are blocked, their threat events. */
export interface NetworkAttackers {
  ips: number
  blocked_ips: number
  events: number
  last_seen: string | null
}

export interface NetworkBan extends NetworkAttackers {
  id: string
  asn: number
  name: string | null
  reason: string | null
  created_at: string | null
  created_by: string | null
}

export interface NetworkBanList {
  items: NetworkBan[]
  enforcement: {
    proxy: { installed: boolean; last_modified: string | null }
    cloudflare: { id: string; name: string; synced: boolean; last_sync_at: string | null }[]
    other_firewalls: string[]
  }
}

export interface NetworkSuggestion extends NetworkAttackers {
  asn: number
  name: string | null
}

export interface NetworkLookup extends NetworkAttackers {
  asn: number
  name: string | null
  ip: string | null
  banned: boolean
  /** Why banning it would cut off your own access, or null when it is fine. */
  not_bannable: string | null
}

type ApiError = Error & { response?: { data?: { detail?: string } } }

export function useNetworkBans() {
  return useQuery({
    queryKey: networkBanKeys.list(),
    queryFn: async () => (await api.get<NetworkBanList>('/api/network-bans/')).data,
    staleTime: 15_000,
  })
}

export function useNetworkSuggestions() {
  return useQuery({
    queryKey: networkBanKeys.suggestions(),
    queryFn: async () => (await api.get<NetworkSuggestion[]>('/api/network-bans/suggestions')).data,
    staleTime: 60_000,
  })
}

/** What banning `q` (an AS number or an IP address) would mean. */
export function useNetworkLookup(q: string) {
  return useQuery({
    queryKey: networkBanKeys.lookup(q),
    queryFn: async () => (await api.get<NetworkLookup>('/api/network-bans/lookup', { params: { q } })).data,
    enabled: q.length > 0,
    retry: false,
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  })
}

export function useBanNetwork() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (payload: { asn: string | number; reason?: string }) =>
      (await api.post<{ asn: number; name: string | null }>('/api/network-bans/', payload)).data,
    onSuccess: (ban) => {
      qc.invalidateQueries({ queryKey: networkBanKeys.all })
      toastSuccess(`AS${ban.asn}${ban.name ? ` (${ban.name})` : ''} is banned`)
    },
    onError: (error: ApiError) => toastError(error.response?.data?.detail || 'Failed to ban the network'),
  })
}

export function useUnbanNetwork() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (ban: NetworkBan) => {
      await api.delete(`/api/network-bans/${ban.id}`)
      return ban
    },
    onSuccess: (ban) => {
      qc.invalidateQueries({ queryKey: networkBanKeys.all })
      toastSuccess(`AS${ban.asn} is no longer banned`)
    },
    onError: (error: ApiError) => toastError(error.response?.data?.detail || 'Failed to unban the network'),
  })
}
