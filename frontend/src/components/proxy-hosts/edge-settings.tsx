'use client'

import Link from 'next/link'
import { Cloud, Lock, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import {
  FALLBACK_PROVIDERS,
  useDnsStatus,
  useEdgeProviders,
  type DnsStatus,
  type EdgeSettingsValue,
} from '@/lib/queries/edge'
import type { CdnProvider, ProxyHost } from '@/types'

const DNS_PROBLEM: Partial<Record<DnsStatus, string>> = {
  dns_only: 'is DNS-only (grey cloud)',
  missing: 'has no DNS record',
}

/**
 * What sits in front of a host, and whether the host refuses everyone else (origin lock).
 * Used by the host form and by the Domains page's defaults.
 *
 * With the lock on and `dnsNames` given, the names are checked against the connected
 * Cloudflare DNS provider: a locked host whose record isn't proxied goes offline.
 */
export function EdgeSettings({
  value,
  onChange,
  dnsNames = [],
  inheritedFrom,
}: {
  value: EdgeSettingsValue
  onChange: (next: EdgeSettingsValue) => void
  dnsNames?: string[]
  /** The domain whose defaults these values came from, shown as a hint. */
  inheritedFrom?: string | null
}) {
  const { data } = useEdgeProviders()
  const providers = data?.providers ?? FALLBACK_PROVIDERS
  const provider = providers.find((p) => p.id === value.cdn_provider) ?? providers[0]
  const lockable = !!provider?.lockable
  const { data: dns } = useDnsStatus(dnsNames, value.origin_lock && lockable)
  const problems = Object.entries(dns ?? {}).filter(([, s]) => DNS_PROBLEM[s])

  const setProvider = (id: CdnProvider) => {
    const next = providers.find((p) => p.id === id)
    // A provider that can't be locked to takes the lock off with it.
    onChange({ ...value, cdn_provider: id, origin_lock: next?.lockable ? value.origin_lock : false })
  }

  return (
    <div className="space-y-5">
      <div className="space-y-1">
        <span className="block text-sm font-medium">Front-facing CDN / WAF</span>
        <Select value={value.cdn_provider} onValueChange={(v) => setProvider(v as CdnProvider)}>
          <SelectTrigger className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {providers.map((p) => (
              <SelectItem key={p.id} value={p.id}>
                {p.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-xs text-muted-foreground">
          Tells nginx which header carries the real visitor IP (<code>{provider?.real_ip_header}</code>
          {provider?.id === 'none' ? ' from a LAN load balancer' : ''}). Get this wrong and traffic logs,
          GeoIP, rate limits and IP blocking all see the CDN&apos;s edge address instead of the visitor.
          The header is only trusted from that provider&apos;s known ranges.
          {inheritedFrom && (
            <>
              {' '}
              These start from the <Link href="/dashboard/domains" className="text-primary underline-offset-4 hover:underline">{inheritedFrom}</Link> defaults.
            </>
          )}
        </p>
      </div>

      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <span className="block text-sm font-medium">
            Only accept traffic from {lockable ? provider.label : 'the CDN'}
          </span>
          <p className="text-xs text-muted-foreground">
            {lockable
              ? `Origin lock: connections that don't come from ${provider.label}'s edge get a 403 and are recorded as threats, so anyone who finds this server's IP can't go around ${provider.label}. Only turn it on once the DNS record is proxied through ${provider.label}.`
              : value.cdn_provider === 'none'
                ? 'Choose the CDN that fronts this host first.'
                : `Not available for ${provider?.label} yet.`}
            {lockable && data && provider.range_count === 0 && (
              <span className="text-amber-700 dark:text-amber-400">
                {' '}
                {provider.label}&apos;s edge ranges haven&apos;t been loaded yet, so the lock isn&apos;t enforced.
              </span>
            )}
          </p>
        </div>
        <Switch
          checked={value.origin_lock && lockable}
          disabled={!lockable}
          onCheckedChange={(on) => onChange({ ...value, origin_lock: on })}
          aria-label="Only accept traffic from the CDN"
        />
      </div>

      {value.origin_lock && lockable && (
        <div className="flex items-start justify-between gap-4 pl-4 border-l">
          <div className="space-y-1">
            <span className="block text-sm font-medium">Also allow the local network</span>
            <p className="text-xs text-muted-foreground">
              Private addresses (192.168.x, 10.x, 172.16–31.x, Docker) can still connect directly, for LAN
              access and health checks.
            </p>
          </div>
          <Switch
            checked={value.origin_lock_allow_lan}
            onCheckedChange={(on) => onChange({ ...value, origin_lock_allow_lan: on })}
            aria-label="Also allow the local network"
          />
        </div>
      )}

      {value.origin_lock && lockable && problems.length > 0 && (
        <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-400">
          <TriangleAlert className="h-4 w-4" />
          <AlertDescription className="text-amber-700 dark:text-amber-400">
            {problems.map(([name, s]) => `${name} ${DNS_PROBLEM[s]}`).join('; ')}. Visitors to{' '}
            {problems.length === 1 ? 'it' : 'them'} would connect straight to this server and be refused: proxy
            the record through {provider.label} first.
          </AlertDescription>
        </Alert>
      )}
    </div>
  )
}

/** On the host list: what fronts the host, and whether it is locked to it. Nothing for a direct host. */
export function EdgeBadge({ host }: { host: Pick<ProxyHost, 'cdn_provider' | 'origin_lock' | 'origin_lock_allow_lan'> }) {
  const { data } = useEdgeProviders()
  if (!host.cdn_provider || host.cdn_provider === 'none') return null
  const label = (data?.providers ?? FALLBACK_PROVIDERS).find((p) => p.id === host.cdn_provider)?.label ?? host.cdn_provider
  if (!host.origin_lock) {
    return (
      <Badge variant="outline" className="gap-1 font-medium border-border bg-muted text-muted-foreground" title={`Behind ${label}; direct connections are still accepted`}>
        <Cloud className="h-3 w-3" />
        {label}
      </Badge>
    )
  }
  return (
    <Badge
      variant="outline"
      className="gap-1 font-medium border-green-500/30 bg-green-500/10 text-green-700 dark:text-green-400"
      title={`Only ${label}${host.origin_lock_allow_lan ? ' and the local network' : ''} can connect`}
    >
      <Lock className="h-3 w-3" />
      {label} only
    </Badge>
  )
}
