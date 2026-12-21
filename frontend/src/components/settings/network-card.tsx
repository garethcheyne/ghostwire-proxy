'use client'

import { useState } from 'react'
import { Loader2, Network, Plus, Router, X } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useSession } from '@/lib/auth-client'
import { toastError, toastSuccess } from '@/lib/toast'
import { looksLikeIpOrCidr, useNetworkSettings, useSaveNetworkSettings } from '@/lib/queries/network'

/** The API keeps at most this many gateway entries. */
const MAX_GATEWAYS = 16

function detail(error: unknown, fallback: string): string {
  const message = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  if (typeof message === 'string') return message
  // FastAPI's own validation errors: a list of { msg }.
  if (Array.isArray(message) && typeof message[0]?.msg === 'string') return message[0].msg
  return fallback
}

/**
 * Settings › Network: the LAN gateway list (enhancement 15). Anyone signed in can see it; only an
 * admin can change it.
 */
export function NetworkCard({
  onTrustedRemoved,
}: {
  /** Called with the addresses a save took off Trusted IPs, so the page's copy stays current. */
  onTrustedRemoved?: (removed: string[]) => void
} = {}) {
  const { data: session } = useSession()
  const isAdmin = session?.user?.role === 'admin'
  const { data, isPending, isError, refetch } = useNetworkSettings()
  const save = useSaveNetworkSettings()
  const [entry, setEntry] = useState('')
  const [saveError, setSaveError] = useState<string | null>(null)

  const gateways = data?.lan_gateway_ips ?? []
  const suggestion = data?.suggestion ?? null

  const saveList = (next: string[], done?: string) => {
    setSaveError(null)
    save.mutate(next, {
      onSuccess: (saved) => {
        setEntry('')
        const removed = saved.removed_from_trusted ?? []
        if (removed.length) onTrustedRemoved?.(removed)
        toastSuccess(
          (done ?? 'Network settings saved.') +
            (removed.length
              ? ` ${removed.join(', ')} was taken off Trusted IPs, so its traffic is now logged as internal.`
              : ' It takes effect within a minute.'),
        )
      },
      onError: (error) => {
        const message = detail(error, 'Could not save the network settings')
        setSaveError(message)
        toastError(message)
      },
    })
  }

  const add = (raw: string) => {
    const value = raw.trim()
    if (!value) return
    if (!looksLikeIpOrCidr(value)) {
      setSaveError('Enter an IP address or a CIDR range, for example 192.168.0.1 or 10.0.0.0/30.')
      return
    }
    if (gateways.includes(value)) {
      setSaveError(`${value} is already in the list.`)
      return
    }
    if (gateways.length >= MAX_GATEWAYS) {
      setSaveError(`At most ${MAX_GATEWAYS} entries.`)
      return
    }
    saveList([...gateways, value], `${value} added as a LAN gateway`)
  }

  const remove = (value: string) => saveList(gateways.filter((g) => g !== value), `${value} removed`)

  return (
    <div className="rounded-xl border border-border bg-card p-6">
      <h2 className="text-lg font-semibold mb-2 flex items-center gap-2">
        <Network className="h-5 w-5 text-muted-foreground" />
        Network
      </h2>
      <p className="text-sm text-muted-foreground mb-4">
        When your own devices open a site by its public name, the router sends them back in and they
        all show up as its address (NAT loopback). Requests from the LAN gateway addresses below are
        logged and labelled &ldquo;LAN (via gateway)&rdquo;, skip the WAF, honeypot traps, rate limiting
        and AI-agent detection, are never scored or blocked, and are left out of the dashboards unless
        you turn on &ldquo;Show internal traffic&rdquo;.
      </p>
      <p className="text-sm text-muted-foreground mb-4">
        Until a list is saved here, this server&apos;s own default gateway is used automatically once
        outside visitors are seen arriving with their real addresses. An address added here is taken
        off Trusted IPs, because trusted traffic isn&apos;t logged at all.
      </p>

      {isPending ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          Loading network settings…
        </div>
      ) : isError ? (
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          Couldn&apos;t load the network settings.
          <Button variant="outline" size="sm" onClick={() => refetch()}>
            Try again
          </Button>
        </div>
      ) : (
        <div className="space-y-4">
          {isAdmin && suggestion && !gateways.includes(suggestion.ip) && (
            <Alert>
              <Router />
              <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
                {suggestion.source === 'host_gateway' ? (
                  <span>
                    This server&apos;s default gateway is{' '}
                    <span className="font-mono" data-private="ip">{suggestion.ip}</span>
                    {suggestion.requests > 0
                      ? ` (${suggestion.requests.toLocaleString()} requests in the last hour)`
                      : ''}
                    . Use it as the LAN gateway?
                  </span>
                ) : (
                  <span>
                    Detected <span className="font-mono" data-private="ip">{suggestion.ip}</span> (
                    {suggestion.requests.toLocaleString()} requests in the last hour). Use this?
                  </span>
                )}
                <Button size="sm" onClick={() => add(suggestion.ip)} disabled={save.isPending}>
                  Use this
                </Button>
              </AlertDescription>
            </Alert>
          )}

          <div>
            <p className="text-sm font-medium mb-2">LAN gateway addresses</p>
            {gateways.length === 0 ? (
              <p className="text-sm text-muted-foreground italic">None set</p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {gateways.map((ip) => (
                  <Badge key={ip} variant="secondary" className="h-7 gap-1.5 pl-2.5 font-mono text-sm font-normal">
                    <span data-private="ip">{ip}</span>
                    {isAdmin && (
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => remove(ip)}
                        disabled={save.isPending}
                        aria-label={`Remove ${ip}`}
                        className="text-muted-foreground hover:text-destructive"
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </Badge>
                ))}
              </div>
            )}
          </div>

          {isAdmin ? (
            <div className="flex flex-wrap gap-2">
              <Input
                value={entry}
                onChange={(e) => {
                  setEntry(e.target.value)
                  setSaveError(null)
                }}
                onKeyDown={(e) => e.key === 'Enter' && add(entry)}
                placeholder="e.g. 192.168.0.1 or 10.0.0.0/30"
                aria-label="LAN gateway IP or CIDR"
                className="max-w-sm"
              />
              <Button onClick={() => add(entry)} disabled={save.isPending || !entry.trim()}>
                {save.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                Add
              </Button>
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">Only an admin can change these.</p>
          )}

          {saveError && <p className="text-sm text-destructive">{saveError}</p>}
        </div>
      )}
    </div>
  )
}
