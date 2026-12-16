'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ArrowUpCircle, Shield, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useRouter } from 'next/navigation'
import api from '@/lib/api'

interface UpdateInfo {
  checked: boolean
  app_update_available: boolean
  app_latest_version: string | null
  app_current_version: string | null
  base_image_updates: number
  base_image_details: { container: string; image: string }[]
  checked_at: string | null
}

export function UpdateBanner() {
  const [dismissed, setDismissed] = useState(false)
  const router = useRouter()

  // Every page shows this, so it's one cached query: polled every 5 minutes while the tab is
  // visible (React Query pauses the interval in hidden tabs) and not refetched per page.
  const { data: update } = useQuery({
    queryKey: ['updates', 'available'],
    queryFn: async () => (await api.get<UpdateInfo>('/api/updates/available')).data,
    staleTime: 5 * 60_000,
    refetchInterval: 5 * 60_000,
    // A background check: a failure just means no banner.
    retry: false,
  })

  if (dismissed || !update?.checked) return null

  const hasAppUpdate = update.app_update_available
  const hasBaseUpdates = update.base_image_updates > 0

  if (!hasAppUpdate && !hasBaseUpdates) return null

  return (
    <div className="relative border-b border-brand/20 bg-brand/10 px-4 py-2">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 text-sm">
          {hasAppUpdate && (
            <div className="flex items-center gap-2 text-brand">
              <ArrowUpCircle className="h-4 w-4" />
              <span>
                Version <strong>{update.app_latest_version}</strong> is available
                <span className="text-muted-foreground ml-1">
                  (current: {update.app_current_version})
                </span>
              </span>
            </div>
          )}
          {hasAppUpdate && hasBaseUpdates && (
            <span className="text-muted-foreground">·</span>
          )}
          {hasBaseUpdates && (
            <div className="flex items-center gap-2 text-amber-700 dark:text-amber-400">
              <Shield className="h-4 w-4" />
              <span>
                {update.base_image_updates} container{update.base_image_updates !== 1 ? 's have' : ' has'} security updates
              </span>
            </div>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            className="h-7 text-xs text-brand hover:text-brand"
            onClick={() => router.push('/dashboard/system?tab=updates')}
          >
            View Updates
          </Button>
          <Button
            variant="ghost"
            size="icon-xs"
            onClick={() => setDismissed(true)}
            title="Dismiss"
            aria-label="Dismiss"
          >
            <X />
          </Button>
        </div>
      </div>
    </div>
  )
}
