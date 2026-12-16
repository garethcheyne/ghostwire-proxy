import { useEffect, useEffectEvent, useRef } from 'react'

/** Data fetched more recently than this is not refetched when the tab comes back into view. */
const REFETCH_ON_FOCUS_AFTER_MS = 60_000

/**
 * Hook that replaces the common `useEffect(() => { fetchData() }, [deps])` pattern.
 * Adds a re-fetch when the browser tab comes back into view, but only if the last fetch finished
 * more than 60 s ago (as React Query's staleTime does), so flicking between tabs costs nothing.
 *
 * If the fetcher returns a promise, the time it settles successfully is what counts; a fetcher
 * that rejects leaves the old time, so the next return to the tab tries again.
 *
 * Usage:
 *   usePageData(fetchData)                      // fetch on mount + refetch on focus when stale
 *   usePageData(fetchData, [activeTab, period]) // fetch on mount + deps change + refetch on focus
 */
export function usePageData(fetcher: () => unknown, deps: any[] = []) {
  const lastFetchedAt = useRef(0)

  // Always calls the latest fetcher, without making it an effect dependency.
  const fetchLatest = useEffectEvent(() => {
    const result = fetcher()
    if (result && typeof (result as Promise<unknown>).then === 'function') {
      ;(result as Promise<unknown>).then(
        () => { lastFetchedAt.current = Date.now() },
        () => {},
      )
    } else {
      lastFetchedAt.current = Date.now()
    }
  })

  // Fetch on mount and when deps change
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { fetchLatest() }, deps)

  // Refetch when the tab comes back into view, if what it shows is more than a minute old.
  useEffect(() => {
    const onVisibility = () => {
      if (document.hidden) return
      if (Date.now() - lastFetchedAt.current > REFETCH_ON_FOCUS_AFTER_MS) fetchLatest()
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [])
}
