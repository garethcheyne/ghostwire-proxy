'use client'

import { useQuery, useMutation, useQueryClient, keepPreviousData } from '@tanstack/react-query'
import api from '@/lib/api'
import { toastError, toastSuccess } from '@/lib/toast'
import type { ProxyHost, ProxyHostGroup } from '@/types'
import { proxyHostKeys, type ListParams } from './keys'

export interface ProxyHostListResult {
  items: ProxyHost[]
  total: number
}

async function fetchProxyHosts(params: ListParams): Promise<ProxyHostListResult> {
  const response = await api.get<ProxyHost[]>('/api/proxy-hosts', { params })
  const total = Number(response.headers['x-total-count'] ?? response.data.length)
  return { items: response.data, total }
}

export function useProxyHosts(params: ListParams = {}) {
  return useQuery({
    queryKey: proxyHostKeys.list(params),
    queryFn: () => fetchProxyHosts(params),
    staleTime: 15_000,
    placeholderData: keepPreviousData,
  })
}

/** The API's largest page (`limit` is capped at 100 in backend/app/api/routes/proxy_hosts.py). */
export const PROXY_HOSTS_MAX_PAGE = 100

/**
 * Every proxy host, for host pickers and name lookups. Reads pages of 100 until X-Total-Count is
 * reached (one request on almost every install). Under proxyHostKeys.lists(), so host writes
 * invalidate it like the paged lists.
 */
export function useAllProxyHosts() {
  return useQuery({
    queryKey: [...proxyHostKeys.lists(), 'all'] as const,
    queryFn: async () => {
      const first = await fetchProxyHosts({ limit: PROXY_HOSTS_MAX_PAGE })
      const items = [...first.items]
      while (items.length < first.total) {
        const next = await fetchProxyHosts({ skip: items.length, limit: PROXY_HOSTS_MAX_PAGE })
        if (next.items.length === 0) break
        items.push(...next.items)
      }
      return items
    },
    staleTime: 60_000,
  })
}

export function useProxyHostGroups() {
  return useQuery({
    queryKey: proxyHostKeys.groups(),
    queryFn: async () => {
      const response = await api.get<ProxyHostGroup[]>('/api/proxy-hosts/groups')
      return response.data
    },
    staleTime: 15_000,
  })
}

export function useProxyHost(id: string | undefined) {
  return useQuery({
    queryKey: id ? proxyHostKeys.detail(id) : ['proxy-hosts', 'detail', 'none'],
    queryFn: async () => {
      const response = await api.get<ProxyHost>(`/api/proxy-hosts/${id}`)
      return response.data
    },
    enabled: Boolean(id),
    staleTime: 15_000,
  })
}

export function useCreateProxyHost() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (payload: Partial<ProxyHost>) => {
      const response = await api.post<ProxyHost>('/api/proxy-hosts', payload)
      return response.data
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: proxyHostKeys.all })
      toastSuccess('Proxy host created')
    },
    onError: (error: Error & { response?: { data?: { detail?: string } } }) => {
      toastError(error.response?.data?.detail || 'Failed to create proxy host')
    },
  })
}

export function useUpdateProxyHost(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (payload: Partial<ProxyHost>) => {
      const response = await api.put<ProxyHost>(`/api/proxy-hosts/${id}`, payload)
      return response.data
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: proxyHostKeys.all })
      toastSuccess('Proxy host updated')
    },
    onError: (error: Error & { response?: { data?: { detail?: string } } }) => {
      toastError(error.response?.data?.detail || 'Failed to update proxy host')
    },
  })
}

export function useDeleteProxyHost() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (id: string) => {
      await api.delete(`/api/proxy-hosts/${id}`)
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: proxyHostKeys.all })
      toastSuccess('Proxy host deleted')
    },
    onError: (error: Error & { response?: { data?: { detail?: string } } }) => {
      toastError(error.response?.data?.detail || 'Failed to delete proxy host')
    },
  })
}
