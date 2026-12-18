'use client'

import { createContext, useCallback, useContext, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { useQueryClient } from '@tanstack/react-query'

import { closeAllModals } from '@/components/ui/modal'
import { useConfirm } from '@/components/confirm-dialog'
import api from '@/lib/api'
import { toastError, toastSuccess } from '@/lib/toast'
import { useKnownIpMap, type KnownIpLabel } from '@/lib/queries/known-ips'
import { analyticsKeys, trafficKeys, wafKeys } from '@/lib/queries/keys'

// Both open only on demand (from an IP's hover card), and this provider sits in the dashboard
// layout, so loading them statically put recharts (IpReport's chart) in every page's bundle.
const KnownIpQuickAdd = dynamic(() => import('@/components/known-ip-quick-add'), { ssr: false })
const IpReport = dynamic(() => import('@/components/ip-report'), { ssr: false })

/** What the confirmation needs to know about the address (from its block status). */
export interface IpBlockContext {
  /** An address on the operator's own network: the confirmation warns about it. */
  isPrivate?: boolean
}

interface IpActions {
  labelIp: (ip: string) => void
  showReport: (ip: string) => void
  /** Block on every site: for `minutes`, or permanently when null. Confirms first. */
  blockIp: (ip: string, minutes: number | null, ctx?: IpBlockContext) => Promise<void>
  /** Push to every connected firewall. Confirms first. */
  firewallBanIp: (ip: string, ctx?: IpBlockContext) => Promise<void>
  /** Lift a block or firewall ban. Confirms first. */
  unblockIp: (ip: string) => Promise<void>
}

const noop: IpActions = {
  labelIp: () => {},
  showReport: () => {},
  blockIp: async () => {},
  firewallBanIp: async () => {},
  unblockIp: async () => {},
}

/**
 * Fired after a block, ban or unblock from an IP card, for lists that aren't React Query queries
 * (the Threats page's actor list) to reload.
 */
export const THREAT_ACTORS_CHANGED = 'ghostwire:threat-actors-changed'

function durationText(minutes: number | null): string {
  if (minutes === null) return 'until you unblock it'
  if (minutes % 1440 === 0) {
    const days = minutes / 1440
    return days === 1 ? 'for 24 hours' : `for ${days} days`
  }
  if (minutes % 60 === 0) return `for ${minutes / 60} hours`
  return `for ${minutes} minutes`
}

function privateWarning(ip: string, ctx?: IpBlockContext): string {
  return ctx?.isPrivate
    ? ` ${ip} is an address on your own network: this cuts that device off from your sites.`
    : ''
}

function errorDetail(error: unknown, fallback: string): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}
const IpActionsContext = createContext<IpActions>(noop)

export const useIpActions = () => useContext(IpActionsContext)

/**
 * Owns the one label dialog and the one traffic report for the whole page.
 *
 * These used to be rendered by IpAddress itself, which meant a table of 50 rows
 * mounted 50 dialog roots, and opening one from inside a hover card nested a
 * Radix dialog inside a Radix popover — which stacked dialogs and left the page
 * unclickable when they unwound. Hoisting them here means exactly one of each
 * exists, mounted above the grid rather than inside a row.
 */
export function IpActionsProvider({ children }: { children: React.ReactNode }) {
  const [labellingIp, setLabellingIp] = useState<string | null>(null)
  const [reportIp, setReportIp] = useState<string | null>(null)
  const knownIps = useKnownIpMap()
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  const afterChange = useCallback(
    (ip: string) => {
      queryClient.invalidateQueries({ queryKey: wafKeys.actorStatus(ip) })
      queryClient.invalidateQueries({ queryKey: wafKeys.blockedIps() })
      queryClient.invalidateQueries({ queryKey: wafKeys.stats() })
      queryClient.invalidateQueries({ queryKey: [...analyticsKeys.all, 'security'] })
      queryClient.invalidateQueries({ queryKey: trafficKeys.clientInfo(ip) })
      window.dispatchEvent(new CustomEvent(THREAT_ACTORS_CHANGED, { detail: { ip } }))
    },
    [queryClient],
  )

  const blockIp = useCallback(
    async (ip: string, minutes: number | null, ctx?: IpBlockContext) => {
      const ok = await confirm({
        title: minutes === null ? `Block ${ip} permanently?` : `Block ${ip}?`,
        description: `Blocks ${ip} on every site ${durationText(minutes)}. Takes effect within a minute.${privateWarning(ip, ctx)}`,
        confirmLabel: 'Block',
        variant: 'destructive',
      })
      if (!ok) return
      try {
        await api.post(
          `/api/waf/actors/${encodeURIComponent(ip)}/block`,
          minutes === null ? undefined : { minutes },
        )
        toastSuccess(minutes === null ? `${ip} blocked permanently` : `${ip} blocked ${durationText(minutes)}`)
      } catch (error) {
        toastError(errorDetail(error, `Could not block ${ip}`))
      } finally {
        afterChange(ip)
      }
    },
    [confirm, afterChange],
  )

  const firewallBanIp = useCallback(
    async (ip: string, ctx?: IpBlockContext) => {
      const ok = await confirm({
        title: `Firewall ban ${ip}?`,
        description: `Pushes ${ip} to every connected firewall, which blocks it at the network edge for all traffic, not only your sites.${privateWarning(ip, ctx)}`,
        confirmLabel: 'Firewall ban',
        variant: 'destructive',
      })
      if (!ok) return
      try {
        await api.post(`/api/waf/actors/${encodeURIComponent(ip)}/firewall-ban`)
        toastSuccess(`${ip} pushed to your firewalls`)
      } catch (error) {
        toastError(errorDetail(error, `Could not firewall ban ${ip}`))
      } finally {
        afterChange(ip)
      }
    },
    [confirm, afterChange],
  )

  const unblockIp = useCallback(
    async (ip: string) => {
      const ok = await confirm({
        title: `Unblock ${ip}?`,
        description: `Lifts the block on ${ip} and removes it from any firewall it was pushed to, so its requests reach your sites again within a minute.`,
        confirmLabel: 'Unblock',
      })
      if (!ok) return
      try {
        const { data } = await api.post(`/api/waf/actors/${encodeURIComponent(ip)}/unblock`)
        const removed = Number(data?.firewalls_removed || 0)
        toastSuccess(
          removed > 0
            ? `${ip} unblocked and removed from ${removed} firewall${removed === 1 ? '' : 's'}`
            : `${ip} unblocked`,
        )
      } catch (error) {
        toastError(errorDetail(error, `Could not unblock ${ip}`))
      } finally {
        afterChange(ip)
      }
    },
    [confirm, afterChange],
  )

  // These are reached from the IP hover card, which is often itself inside a
  // dialog (a request-details view, say). Close whatever is open first so the
  // label dialog replaces it rather than stacking on top of it.
  const labelIp = useCallback((ip: string) => {
    closeAllModals()
    setReportIp(null)
    setLabellingIp(ip)
  }, [])

  const showReport = useCallback((ip: string) => {
    closeAllModals()
    setLabellingIp(null)
    setReportIp(ip)
  }, [])

  // Stable identity: Modal keys its close registry on this function, so a new
  // one each render would add and remove the entry on every render.
  const handleLabelOpenChange = useCallback((open: boolean) => {
    if (!open) setLabellingIp(null)
  }, [])

  const value = useMemo(
    () => ({ labelIp, showReport, blockIp, firewallBanIp, unblockIp }),
    [labelIp, showReport, blockIp, firewallBanIp, unblockIp],
  )

  const existing: KnownIpLabel | null = labellingIp ? knownIps[labellingIp] ?? null : null

  return (
    <IpActionsContext.Provider value={value}>
      {children}
      {labellingIp && (
        <KnownIpQuickAdd
          ip={labellingIp}
          existing={existing}
          open
          onOpenChange={handleLabelOpenChange}
        />
      )}
      {reportIp && <IpReport ip={reportIp} onClose={() => setReportIp(null)} />}
    </IpActionsContext.Provider>
  )
}

export default IpActionsProvider
