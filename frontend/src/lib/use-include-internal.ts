'use client'

import { useCallback } from 'react'
import { usePathname, useRouter, useSearchParams } from 'next/navigation'

/**
 * The URL parameter behind "Show internal traffic". Named like the API's query parameter, so the
 * Traffic page (whose URL is its API query) and the other pages read the same way.
 */
export const INCLUDE_INTERNAL_PARAM = 'include_internal'

/**
 * "Show internal traffic" (LAN devices reaching your sites through the router), kept in the URL
 * so links keep it. Off by default. Callers need a Suspense boundary above them (the dashboard
 * layout has one).
 */
export function useIncludeInternal(): [boolean, (next: boolean) => void] {
  const router = useRouter()
  const pathname = usePathname()
  const searchParams = useSearchParams()
  const value = searchParams.get(INCLUDE_INTERNAL_PARAM) === 'true'
  const query = searchParams.toString()

  const set = useCallback(
    (next: boolean) => {
      const p = new URLSearchParams(query)
      if (next) p.set(INCLUDE_INTERNAL_PARAM, 'true')
      else p.delete(INCLUDE_INTERNAL_PARAM)
      const qs = p.toString()
      router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false })
    },
    [query, pathname, router],
  )

  return [value, set]
}
