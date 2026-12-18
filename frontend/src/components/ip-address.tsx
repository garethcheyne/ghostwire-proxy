'use client'

import { useState, useCallback } from 'react'
import {
  Globe,
  Shield,
  AlertTriangle,
  Crosshair,
  Loader2,
  Tag,
  BarChart3,
  Ban,
  ChevronDown,
  Flame,
  Router,
  ShieldCheck,
} from 'lucide-react'
import {
  HoverCard,
  HoverCardContent,
  HoverCardTrigger,
} from '@/components/ui/hover-card'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from '@/components/ui/sheet'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import api from '@/lib/api'
import { Button } from '@/components/ui/button'
import { useSession } from '@/lib/auth-client'
import { useKnownIpMap } from '@/lib/queries/known-ips'
import { useIsLanGateway } from '@/lib/queries/network'
import {
  BLOCKED_STATUSES,
  useBlockedIpMap,
  useIpBlockStatus,
  type BlockedIp,
  type IpBlockStatus,
} from '@/lib/queries/waf'
import { useIpActions } from '@/components/ip-actions-provider'
import { useCanHover } from '@/hooks/use-can-hover'

interface IpAddressProps {
  ip: string
  countryCode?: string | null
  countryName?: string | null
  className?: string
  /** The row is known to be LAN gateway traffic (a request's is_internal): label it so. */
  isInternal?: boolean
}

// Simple in-memory cache for enrichment data
const enrichmentCache: Record<string, { data: any; fetchedAt: number }> = {}
const CACHE_TTL = 5 * 60 * 1000 // 5 minutes

/**
 * Country badge that shows initials instead of emoji flags
 * (emoji flags don't render on Windows desktop).
 */
export function CountryBadge({ code, name }: { code: string; name?: string | null }) {
  return (
    <span
      className="inline-flex items-center justify-center h-5 w-7 rounded text-[10px] font-bold bg-muted text-muted-foreground shrink-0 uppercase"
      title={name || code}
    >
      {code}
    </span>
  )
}

/**
 * Reusable IP address display: a pill when the address is blocked, and a card with enrichment
 * intel and the block actions. The card opens on hover where there is a mouse, and as a sheet from
 * the bottom of the screen on a tap where there isn't (a hover card never opens on a phone).
 *
 * Usage:
 *   <IpAddress ip="1.2.3.4" />
 *   <IpAddress ip="1.2.3.4" countryCode="US" countryName="United States" />
 */
export function IpAddress({ ip, countryCode, countryName, className, isInternal }: IpAddressProps) {
  // One shared, cached fetch of the operator's labels — not a request per row.
  const knownIps = useKnownIpMap()
  const known = knownIps[ip]
  // The router standing in for LAN devices (Settings › Network); also one shared fetch.
  const isGateway = useIsLanGateway(ip)
  // Every blocked IP, one shared fetch: marks this address wherever it appears.
  const blocked = useBlockedIpMap()[ip]
  const canHover = useCanHover()
  const [data, setData] = useState<any | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(false)
  const { labelIp, showReport, blockIp, firewallBanIp, unblockIp } = useIpActions()
  const { data: session } = useSession()
  const isAdmin = session?.user?.role === 'admin'

  // Controlled so the card stays open while its Block menu (a portal outside the card) is open.
  const [open, setOpen] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  // Asked for once the card has opened; every card for this IP shares the answer.
  const [statusWanted, setStatusWanted] = useState(false)
  const statusQuery = useIpBlockStatus(ip, statusWanted)
  const status = statusQuery.data

  const fetchEnrichment = useCallback(async () => {
    // Check cache
    const cached = enrichmentCache[ip]
    if (cached && Date.now() - cached.fetchedAt < CACHE_TTL) {
      setData(cached.data)
      return
    }

    setLoading(true)
    setError(false)
    try {
      const res = await api.get(`/api/honeypot/enrich/${encodeURIComponent(ip)}`)
      enrichmentCache[ip] = { data: res.data, fetchedAt: Date.now() }
      setData(res.data)
    } catch {
      setError(true)
    } finally {
      setLoading(false)
    }
  }, [ip])

  const handleOpenChange = (next: boolean) => {
    if (!next && menuOpen) return
    setOpen(next)
    if (next) {
      setStatusWanted(true)
      void fetchEnrichment()
    }
  }

  /**
   * Closes the card, then runs an action (each one confirms in its own dialog). The Block menu is
   * non-modal, so no menu layer is still holding the page's pointer events when the dialog opens.
   */
  const run = (action: () => void) => {
    setMenuOpen(false)
    setOpen(false)
    action()
  }

  const ctx = { isPrivate: status?.is_private }
  const gateway = isGateway || Boolean(isInternal) || Boolean(status?.is_lan_gateway)

  const trigger = (
    <button
      // flex-wrap + max-w-full: in a narrow row the badges wrap above the address instead of
      // spilling over whatever sits beside it; a long IPv6 address breaks rather than overflows.
      // whitespace-normal: table cells are nowrap, which would stop any of that.
      className={`inline-flex max-w-full flex-wrap items-center gap-x-1.5 gap-y-1 whitespace-normal text-left font-mono text-xs font-semibold hover:text-blue-600 dark:hover:text-blue-400 transition-colors cursor-pointer ${className || ''}`}
      onClick={(e) => {
        // Rows around this are often clickable; without this the row's own
        // handler fires too and opens a second dialog behind ours.
        e.stopPropagation()
        e.preventDefault()
        if (!canHover) handleOpenChange(true)
      }}
      data-private="ip"
    >
      {gateway ? (
        <span
          className="inline-flex max-w-full items-center gap-1 rounded px-1.5 py-0.5 text-left font-sans text-[10px] font-medium bg-muted text-muted-foreground"
          title="Your router, standing in for devices on your own network"
        >
          <Router className="h-3 w-3" />
          LAN (via gateway)
        </span>
      ) : (
        countryCode && <CountryBadge code={countryCode} name={countryName} />
      )}
      {known && (
        <span
          className={`inline-flex max-w-full items-center rounded px-1.5 py-0.5 text-left text-[10px] font-medium ${
            known.trusted
              ? 'bg-green-500/10 text-green-600 dark:text-green-400'
              : 'bg-blue-500/10 text-blue-600 dark:text-blue-400'
          }`}
          title={known.category ? `${known.label} (${known.category})` : known.label}
        >
          {known.label}
        </span>
      )}
      <span data-private="ip" className="min-w-0 wrap-break-word">{ip}</span>
      {blocked && <BlockedPill blocked={blocked} />}
    </button>
  )

  const card = (
    <>
      <div className={`p-3 border-b bg-muted/30 space-y-1 ${canHover ? '' : 'pr-12'}`}>
        <div className="flex items-center gap-2">
          <Crosshair className="h-4 w-4 text-blue-600 dark:text-blue-400 shrink-0" />
          <code className="text-sm font-bold">{ip}</code>
        </div>
        <StatusLine status={status} />
      </div>

      {gateway && (
        <div className="p-3 border-b space-y-1">
          <h4 className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1">
            <Router className="h-3 w-3" /> LAN (via gateway)
          </h4>
          <p className="text-xs text-muted-foreground">
            This is your router. Devices on your own network that open a site by its public name
            come back in through it, so their requests show its address instead of theirs.
          </p>
        </div>
      )}

      {loading && (
        <div className="flex items-center justify-center py-8 text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin mr-2" />
          <span className="text-xs">Loading intel...</span>
        </div>
      )}

      {error && !loading && (
        <div className="text-xs text-muted-foreground text-center py-6">
          Could not load enrichment data
        </div>
      )}

      {data && !loading && (
        <div className="divide-y">
          {/* Location (the gateway is a private address: it has none) */}
          {!gateway && (
          <div className="p-3 space-y-1.5">
            <h4 className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1">
              <Globe className="h-3 w-3" /> Location
            </h4>
            <div className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
              <Row label="Country" value={data.country_name ? `${data.country_name} (${data.country_code})` : null} />
              <Row label="City" value={data.city} />
              <Row label="Region" value={data.region} />
              <Row label="TZ" value={data.timezone} />
            </div>
          </div>
          )}

          {/* Network */}
          <div className="p-3 space-y-1.5">
            <h4 className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1">
              <Shield className="h-3 w-3" /> Network
            </h4>
            <div className="grid grid-cols-1 gap-y-1 text-xs">
              <Row label="ISP" value={data.isp} />
              <Row label="Org" value={data.org} />
              <Row label="ASN" value={data.asn} mono />
              <Row label="rDNS" value={data.reverse_dns} mono />
            </div>
          </div>

          {/* Reputation + Flags */}
          <div className="p-3 space-y-2">
            <h4 className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1">
              <AlertTriangle className="h-3 w-3" /> Reputation
            </h4>
            {data.abuse_score !== null && data.abuse_score !== undefined ? (
              <div className="flex items-center gap-2">
                <span className="text-xs text-muted-foreground">Abuse:</span>
                <div className="flex-1 h-1.5 bg-muted rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full ${
                      data.abuse_score > 75 ? 'bg-red-500' :
                      data.abuse_score > 50 ? 'bg-orange-500' :
                      data.abuse_score > 25 ? 'bg-yellow-500' : 'bg-green-500'
                    }`}
                    style={{ width: `${Math.min(data.abuse_score, 100)}%` }}
                  />
                </div>
                <span className={`text-xs font-bold ${
                  data.abuse_score > 75 ? 'text-red-600 dark:text-red-400' :
                  data.abuse_score > 50 ? 'text-orange-700 dark:text-orange-400' :
                  data.abuse_score > 25 ? 'text-yellow-700 dark:text-yellow-400' : 'text-green-600 dark:text-green-400'
                }`}>
                  {data.abuse_score}%
                </span>
              </div>
            ) : (
              <span className="text-[10px] text-muted-foreground">No AbuseIPDB data</span>
            )}
            <div className="flex flex-wrap gap-1">
              <Flag label="Tor" value={data.is_tor} />
              <Flag label="Proxy" value={data.is_proxy} />
              <Flag label="VPN" value={data.is_vpn} />
              <Flag label="DC" value={data.is_datacenter} />
            </div>
          </div>
        </div>
      )}
      <div className="p-2 border-t bg-muted/30 flex gap-2">
        <Button variant="outline" size="sm" onClick={() => run(() => labelIp(ip))} className="flex-1 text-xs">
          <Tag className="h-3 w-3" />
          {known ? 'Edit label' : 'Label this IP'}
        </Button>
        <Button variant="outline" size="sm" onClick={() => run(() => showReport(ip))} className="flex-1 text-xs">
          <BarChart3 className="h-3 w-3" />
          View traffic
        </Button>
      </div>
      {isAdmin && (
        <div className="p-2 border-t bg-muted/30">
          {statusQuery.isPending ? (
            <div className="flex items-center justify-center gap-2 py-1 text-[11px] text-muted-foreground">
              <Loader2 className="h-3 w-3 animate-spin" />
              Checking block status…
            </div>
          ) : !status ? (
            <p className="py-1 text-center text-[11px] text-muted-foreground">
              Couldn&apos;t load this IP&apos;s block status.
            </p>
          ) : (
            <div className="space-y-2">
              {!status.can_block && status.reason_cannot_block && (
                <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
                  <ShieldCheck className="h-3 w-3 mt-0.5 shrink-0" />
                  {status.reason_cannot_block}
                </p>
              )}
              <div className="flex gap-2">
                {status.can_block &&
                  status.current_status !== 'perm_blocked' &&
                  status.current_status !== 'firewall_banned' && (
                    <DropdownMenu modal={false} open={menuOpen} onOpenChange={setMenuOpen}>
                      <DropdownMenuTrigger asChild>
                        <Button variant="outline" size="sm" className="flex-1 text-xs">
                          <Ban className="h-3 w-3" />
                          Block
                          <ChevronDown className="h-3 w-3" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="start" onClick={(e) => e.stopPropagation()}>
                        <DropdownMenuItem onSelect={() => run(() => void blockIp(ip, 1440, ctx))}>
                          For 24 hours
                        </DropdownMenuItem>
                        <DropdownMenuItem onSelect={() => run(() => void blockIp(ip, 10080, ctx))}>
                          For 7 days
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          onSelect={() => run(() => void blockIp(ip, null, ctx))}
                        >
                          Permanently
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  )}
                {status.can_firewall_ban && status.current_status !== 'firewall_banned' && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="flex-1 text-xs text-red-600 hover:text-red-600 dark:text-red-400 dark:hover:text-red-400"
                    onClick={() => run(() => void firewallBanIp(ip, ctx))}
                  >
                    <Flame className="h-3 w-3" />
                    Firewall ban
                  </Button>
                )}
                {BLOCKED_STATUSES.includes(status.current_status) && (
                  <Button
                    variant="outline"
                    size="sm"
                    className="flex-1 text-xs"
                    onClick={() => run(() => void unblockIp(ip))}
                  >
                    <ShieldCheck className="h-3 w-3" />
                    Unblock
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </>
  )

  if (!canHover) {
    return (
      <>
        {trigger}
        <Sheet open={open} onOpenChange={handleOpenChange}>
          <SheetContent
            side="bottom"
            className="max-h-[85dvh] gap-0 overflow-y-auto p-0 pb-[env(safe-area-inset-bottom)]"
            // React events bubble out of portals: keep taps in the sheet away from a clickable row.
            onClick={(e) => e.stopPropagation()}
          >
            <SheetTitle className="sr-only">IP address {ip}</SheetTitle>
            <SheetDescription className="sr-only">
              Where {ip} is, who runs it, its reputation and the actions you can take on it.
            </SheetDescription>
            {card}
          </SheetContent>
        </Sheet>
      </>
    )
  }

  return (
    <HoverCard open={open} onOpenChange={handleOpenChange} openDelay={300} closeDelay={100}>
      <HoverCardTrigger asChild>{trigger}</HoverCardTrigger>
      <HoverCardContent
        side="top"
        align="start"
        className="w-80 p-0"
        // React events bubble out of portals: keep clicks in the card away from a clickable row.
        onClick={(e) => e.stopPropagation()}
      >
        {card}
      </HoverCardContent>
    </HoverCard>
  )
}

/** "Blocked" or "FW banned" beside an address that is blocked right now. */
function BlockedPill({ blocked }: { blocked: BlockedIp }) {
  const banned = blocked.status === 'firewall_banned'
  const title = banned
    ? 'Firewall banned: blocked at your firewalls'
    : blocked.until
      ? `Blocked on every site until ${new Date(blocked.until).toLocaleString(undefined, {
          dateStyle: 'medium',
          timeStyle: 'short',
        })}`
      : 'Blocked on every site permanently'
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-sans text-[10px] font-medium shrink-0 bg-red-500/10 text-red-600 dark:text-red-400"
      title={title}
    >
      {banned ? <Flame className="h-3 w-3" /> : <Ban className="h-3 w-3" />}
      {banned ? 'FW banned' : 'Blocked'}
    </span>
  )
}

/** "Blocked until …", "Blocked permanently", "Firewall banned", or nothing. */
function StatusLine({ status }: { status: IpBlockStatus | undefined }) {
  if (!status) return null
  let text: string | null = null
  if (status.current_status === 'firewall_banned') text = 'Firewall banned'
  else if (status.current_status === 'perm_blocked') text = 'Blocked permanently'
  else if (status.current_status === 'temp_blocked') {
    text = status.temp_block_until
      ? `Blocked until ${new Date(status.temp_block_until).toLocaleString(undefined, {
          dateStyle: 'medium',
          timeStyle: 'short',
        })}`
      : 'Blocked'
  }
  if (!text) return null
  return (
    <p className="flex items-center gap-1.5 text-xs font-medium text-red-600 dark:text-red-400">
      <Ban className="h-3 w-3 shrink-0" />
      {text}
    </p>
  )
}

function Row({ label, value, mono }: { label: string; value: string | null; mono?: boolean }) {
  if (!value) return null
  return (
    <div className="flex items-center justify-between gap-2 min-w-0">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className={`truncate text-right ${mono ? 'font-mono text-[10px]' : ''}`}>{value}</span>
    </div>
  )
}

function Flag({ label, value }: { label: string; value: boolean | null }) {
  if (value === null || value === undefined) return null
  if (!value) return null
  return (
    <span className="text-[10px] px-1.5 py-0.5 rounded-full bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20 font-medium">
      {label}
    </span>
  )
}

export default IpAddress
