'use client'

import { useQuery } from '@tanstack/react-query'
import api from '@/lib/api'
import { honeypotKeys } from './keys'

export function useHoneypotTraps(params: { enabled?: boolean } = {}) {
  return useQuery({
    queryKey: honeypotKeys.traps(params),
    queryFn: async () => {
      const response = await api.get('/api/honeypot/traps', { params })
      return response.data
    },
    staleTime: 30_000,
  })
}
