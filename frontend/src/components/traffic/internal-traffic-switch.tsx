'use client'

import { useId } from 'react'
import { Switch } from '@/components/ui/switch'

/**
 * "Show internal traffic": brings back requests from your LAN gateway (your own devices reaching
 * your sites through the router), which the figures leave out by default.
 */
export function InternalTrafficSwitch({
  checked,
  onCheckedChange,
  className,
}: {
  checked: boolean
  onCheckedChange: (next: boolean) => void
  className?: string
}) {
  const id = useId()
  return (
    <div
      className={`flex h-9 items-center gap-2 rounded-lg border border-input px-3 ${className ?? ''}`}
      title="Include requests from your LAN gateway: your own devices reaching your sites through the router. Set the gateway in Settings › Network."
    >
      <Switch id={id} checked={checked} onCheckedChange={onCheckedChange} />
      <label htmlFor={id} className="whitespace-nowrap text-sm font-medium text-muted-foreground">
        Show internal traffic
      </label>
    </div>
  )
}
