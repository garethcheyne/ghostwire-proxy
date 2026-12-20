'use client'

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import api from '@/lib/api'
import { toastError, toastSuccess } from '@/lib/toast'
import type { CdnProvider } from '@/types'
import { edgeKeys, proxyHostKeys } from './keys'

/** A service that can front a host, from GET /api/edge/providers. */
export interface EdgeProvider {
  id: CdnProvider
  label: string
  description: string
  real_ip_header: string
  /** A host can be origin-locked to it (its edge ranges are known). */
  lockable: boolean
  range_count: number
}

export interface EdgeSettingsValue {
  cdn_provider: CdnProvider
  origin_lock: boolean
  origin_lock_allow_lan: boolean
}

export interface EdgeDomainHost extends EdgeSettingsValue {
  id: string
  domain_names: string[]
  enabled: boolean
  /** Already has the domain's defaults. */
  matches: boolean
}

export interface EdgeDomain extends EdgeSettingsValue {
  id: string
  domain: string
  created_at: string | null
  updated_at: string | null
  hosts: EdgeDomainHost[]
}

/** What the DNS provider says about a name. */
export type DnsStatus = 'proxied' | 'dns_only' | 'missing' | 'unmanaged' | 'error'

type ApiError = Error & { response?: { data?: { detail?: unknown } } }

/** The API's error detail as one line (FastAPI validation errors come as a list). */
export function errorDetail(error: unknown, fallback: string): string {
  const detail = (error as ApiError).response?.data?.detail
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map((d) => (typeof d === 'object' && d && 'msg' in d ? String(d.msg).replace(/^Value error, /, '') : String(d)))
      .join('; ')
  }
  return fallback
}

/** Used until the providers load, so the host form never shows an empty list. */
export const FALLBACK_PROVIDERS: EdgeProvider[] = [
  { id: 'none', label: 'None — reached directly', description: '', real_ip_header: 'X-Forwarded-For', lockable: false, range_count: 0 },
  { id: 'cloudflare', label: 'Cloudflare', description: '', real_ip_header: 'CF-Connecting-IP', lockable: true, range_count: 0 },
  { id: 'imperva', label: 'Imperva / Incapsula', description: '', real_ip_header: 'Incap-Client-IP', lockable: false, range_count: 0 },
  { id: 'generic', label: 'Other reverse proxy / load balancer', description: '', real_ip_header: 'X-Forwarded-For', lockable: false, range_count: 0 },
]

export function useEdgeProviders() {
  return useQuery({
    queryKey: edgeKeys.providers(),
    queryFn: async () =>
      (await api.get<{ providers: EdgeProvider[]; ranges_updated_at: string | null }>('/api/edge/providers')).data,
    staleTime: 5 * 60_000,
  })
}

export function useRefreshEdgeRanges() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async () => (await api.post<{ range_counts: Record<string, number> }>('/api/edge/providers/refresh')).data,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: edgeKeys.providers() })
      toastSuccess('Edge ranges refreshed')
    },
    onError: (e) => toastError(errorDetail(e, 'Could not refresh the edge ranges')),
  })
}

export function useEdgeDomains() {
  return useQuery({
    queryKey: edgeKeys.domains(),
    queryFn: async () => (await api.get<EdgeDomain[]>('/api/edge/domains')).data,
    staleTime: 30_000,
  })
}

export function useSaveEdgeDomain() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ id, ...body }: EdgeSettingsValue & { id?: string; domain?: string }) =>
      id
        ? (await api.put<EdgeDomain>(`/api/edge/domains/${id}`, body)).data
        : (await api.post<EdgeDomain>('/api/edge/domains', body)).data,
    onSuccess: (_d, vars) => {
      qc.invalidateQueries({ queryKey: edgeKeys.domains() })
      toastSuccess(vars.id ? 'Domain defaults saved' : 'Domain added')
    },
    onError: (e) => toastError(errorDetail(e, 'Could not save the domain defaults')),
  })
}

export function useDeleteEdgeDomain() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/api/edge/domains/${id}`)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: edgeKeys.domains() })
      toastSuccess('Domain defaults removed; hosts keep their settings')
    },
    onError: (e) => toastError(errorDetail(e, 'Could not remove the domain')),
  })
}

export function useApplyEdgeDomain() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (id: string) =>
      (await api.post<{ updated: number; message: string }>(`/api/edge/domains/${id}/apply`)).data,
    onSuccess: (data) => {
      qc.invalidateQueries({ queryKey: edgeKeys.domains() })
      qc.invalidateQueries({ queryKey: proxyHostKeys.all })
      toastSuccess(data.message)
    },
    onError: (e) => toastError(errorDetail(e, 'Could not apply the defaults')),
  })
}

/** What the DNS provider says about each name (only asked while `enabled`). */
export function useDnsStatus(names: string[], enabled: boolean) {
  const sorted = [...new Set(names.map((n) => n.toLowerCase()).filter((n) => n && !n.startsWith('*.')))].sort()
  return useQuery({
    queryKey: edgeKeys.dns(sorted),
    queryFn: async () =>
      (await api.post<{ status: Record<string, DnsStatus> }>('/api/edge/dns-check', { names: sorted })).data.status,
    enabled: enabled && sorted.length > 0,
    staleTime: 60_000,
  })
}

/** The most specific domain covering every name (mirrors covering_domain in the API). */
export function coveringDomain(names: string[], domains: EdgeDomain[]): EdgeDomain | null {
  const clean = names.map((n) => n.toLowerCase().replace(/^\*\./, '')).filter(Boolean)
  if (!clean.length) return null
  let best: EdgeDomain | null = null
  for (const d of domains) {
    const dn = d.domain.toLowerCase()
    if (clean.every((n) => n === dn || n.endsWith(`.${dn}`)) && (!best || dn.length > best.domain.length)) best = d
  }
  return best
}
