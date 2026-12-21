'use client'

import { createPortal } from 'react-dom'
import { useState, useEffect, useEffectEvent, useMemo } from 'react'
import { useSearchParams } from 'next/navigation'
import { RowSelectionState } from '@tanstack/react-table'
import { useQueryClient } from '@tanstack/react-query'
import { usePageData } from '@/lib/use-page-data'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  AlertTriangle,
  Shield,
  ShieldBan,
  ShieldCheck,
  Eye,
  Loader2,
  Search,
  Trash2,
  Globe,
  X,
  Crosshair,
  RefreshCw,
  Flame,
  Unlock,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { DataTable } from '@/components/data-table'
import { createEventColumns, type ThreatEvent } from '@/components/threats/event-columns'
import { createActorColumns, type ThreatActor } from '@/components/threats/actor-columns'
import api from '@/lib/api'
import { useDebounced } from '@/lib/use-debounced'
import { useWafEvents, type WafEvent } from '@/lib/queries/waf'
import { wafKeys } from '@/lib/queries/keys'
import { useConfirm } from '@/components/confirm-dialog'
import { IpAddress } from '@/components/ip-address'
import { THREAT_ACTORS_CHANGED } from '@/components/ip-actions-provider'
import { HoneypotTabs } from '@/components/threats/honeypot-tabs'
import { Bug } from 'lucide-react'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { AlertTriangle as HeaderIcon } from 'lucide-react'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { ChevronDown } from 'lucide-react'

interface ThreatStats {
  total_events: number
  events_today: number
  events_this_week: number
  total_actors: number
  blocked_actors: number
  top_categories: Array<{ category: string; count: number }>
  top_actors: Array<{ ip: string; score: number; events: number; status: string }>
  severity_breakdown: Record<string, number>
}

const severityColors: Record<string, string> = {
  critical: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/20',
  high: 'bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-500/20',
  medium: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400 border-yellow-500/20',
  low: 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20',
}

const statusColors: Record<string, string> = {
  monitored: 'bg-slate-500/10 text-muted-foreground',
  warned: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400',
  temp_blocked: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  perm_blocked: 'bg-red-500/10 text-red-600 dark:text-red-400',
  firewall_banned: 'bg-purple-500/10 text-brand-2',
}

const SEVERITY_OPTIONS = [
  { v: 'critical', l: 'Critical' }, { v: 'high', l: 'High' }, { v: 'medium', l: 'Medium' }, { v: 'low', l: 'Low' },
]
const CATEGORY_OPTIONS = [
  { v: 'sqli', l: 'SQL Injection' }, { v: 'xss', l: 'XSS' }, { v: 'path_traversal', l: 'Path Traversal' },
  { v: 'rce', l: 'RCE' }, { v: 'scanner', l: 'Scanner' }, { v: 'injection', l: 'Injection' },
  { v: 'sensitive_data', l: 'Sensitive Data' }, { v: 'recon', l: 'Recon' }, { v: 'dos', l: 'DoS' },
  { v: 'blocked_ip', l: 'Blocked IP' }, { v: 'origin_bypass', l: 'Origin bypass' },
  { v: 'edge_probe', l: 'Blocked at Cloudflare' },
]
/** Events per API page (the API's cap); the table pages through them 25 at a time. */
const EVENTS_PAGE = 200
/** "Any" in the single-choice filter menus (Radix radio items can't have an empty value). */
const ANY = '__any__'

/** A whole IPv4 or IPv6 address, which the API can match exactly. */
const isCompleteIp = (v: string) =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(':') && /^[0-9a-f:.]+$/i.test(v) && v.split(':').length >= 3)

const categoryColors: Record<string, string> = {
  sqli: 'bg-red-500/10 text-red-600 dark:text-red-400',
  xss: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  path_traversal: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400',
  rce: 'bg-purple-500/10 text-brand-2',
  scanner: 'bg-blue-500/10 text-blue-600 dark:text-blue-400',
  origin_bypass: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  edge_probe: 'bg-sky-500/10 text-sky-700 dark:text-sky-400',
}

export default function ThreatsPage() {
  const confirm = useConfirm()
  // ?tab=events|actors|honeypot|traps|hits opens that tab (old /dashboard/honeypot redirects here).
  const requestedTab = useSearchParams().get('tab')
  const [activeTab, setActiveTab] = useState<'overview' | 'events' | 'actors' | 'honeypot' | 'traps' | 'hits'>(
    (['events', 'actors', 'honeypot', 'traps', 'hits'] as const).find((t) => t === requestedTab) ?? 'overview'
  )
  const queryClient = useQueryClient()
  const [stats, setStats] = useState<ThreatStats | null>(null)
  const [actors, setActors] = useState<ThreatActor[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [actorsLoaded, setActorsLoaded] = useState(false)

  // Firewall connector status
  const [firewallAvailable, setFirewallAvailable] = useState(false)

  // Event filters: applied by the API, so they search every event, not just the newest page.
  const [evFilterIp, setEvFilterIp] = useState('')
  const [evFilterSeverity, setEvFilterSeverity] = useState('')
  const [evFilterCategory, setEvFilterCategory] = useState('')
  const evIp = useDebounced(evFilterIp.trim(), 400)
  // The API matches client_ip exactly, so only a whole address goes to it; a partial one narrows
  // the page on screen.
  const evServerIp = isCompleteIp(evIp) ? evIp : ''
  // The page belongs to the filters it was picked under: new filters start from the newest events.
  const evFilterKey = `${evFilterCategory}|${evFilterSeverity}|${evServerIp}`
  const [evPageState, setEvPageState] = useState({ key: evFilterKey, page: 0 })
  const evPage = evPageState.key === evFilterKey ? evPageState.page : 0
  const setEvPage = (page: number) => setEvPageState({ key: evFilterKey, page })
  const eventsQuery = useWafEvents(
    {
      category: evFilterCategory,
      severity: evFilterSeverity,
      client_ip: evServerIp,
      skip: evPage * EVENTS_PAGE,
      limit: EVENTS_PAGE,
    },
    { enabled: activeTab === 'events' },
  )
  const events: WafEvent[] = useMemo(() => eventsQuery.data ?? [], [eventsQuery.data])
  const evHasNextPage = events.length === EVENTS_PAGE

  // Actor filters
  const [actorFilterIp, setActorFilterIp] = useState('')
  const [actorFilterStatus, setActorFilterStatus] = useState<string[]>([])

  // Actor expanded events
  const [expandedActorIp, setExpandedActorIp] = useState<string | null>(null)
  const [actorEvents, setActorEvents] = useState<ThreatEvent[]>([])
  const [loadingActorEvents, setLoadingActorEvents] = useState(false)

  // IP Intel panel
  const [intelIp, setIntelIp] = useState<string | null>(null)
  const [intelData, setIntelData] = useState<any | null>(null)
  const [loadingIntel, setLoadingIntel] = useState(false)

  // Actor row selection
  const [actorRowSelection, setActorRowSelection] = useState<RowSelectionState>({})

  // Fetch firewall connector status once
  useEffect(() => {
    api.get('/api/firewalls/status')
      .then(res => setFirewallAvailable(res.data.has_enabled_connectors))
      .catch(() => setFirewallAvailable(false))
  }, [])

  const refetchEvents = () => queryClient.invalidateQueries({ queryKey: [...wafKeys.all, 'events'] })

  /** Loads the active tab; resolves false if that failed. */
  const fetchData = async (): Promise<boolean> => {
    // The events tab is a React Query query (eventsQuery); the actions below refresh it too.
    if (activeTab === 'events') {
      await refetchEvents()
      return true
    }
    if (activeTab !== 'overview' && activeTab !== 'actors') return true
    const tab = activeTab
    // The skeleton and error only show while the tab has no data yet (see showSkeleton below), so
    // a refetch keeps the current data on screen until the new arrives.
    setIsLoading(true)
    setLoadError(false)
    try {
      if (tab === 'overview') {
        const res = await api.get('/api/waf/stats')
        setStats(res.data)
      } else {
        const res = await api.get('/api/waf/actors?limit=200')
        setActors(res.data)
        setActorsLoaded(true)
        // Every block, ban and unblock here ends in this reload: the "Blocked" pills follow it.
        queryClient.invalidateQueries({ queryKey: wafKeys.blockedIps() })
      }
      return true
    } catch (error) {
      console.error('Failed to fetch threat data:', error)
      setLoadError(true)
      return false
    } finally {
      setIsLoading(false)
    }
  }

  // A failed load rejects, so returning to the browser tab tries again.
  usePageData(async () => {
    if (!(await fetchData())) throw new Error('threat data failed to load')
  }, [activeTab])

  // A block, ban or unblock from an IP hover card changes the actor list and the stats.
  const reloadAfterIpAction = useEffectEvent(() => {
    void fetchData()
  })
  useEffect(() => {
    const onChange = () => reloadAfterIpAction()
    window.addEventListener(THREAT_ACTORS_CHANGED, onChange)
    return () => window.removeEventListener(THREAT_ACTORS_CHANGED, onChange)
  }, [])

  // ── Actions ──────────────────────────────────────────────────

  const handleBlockIp = async (ip: string) => {
    if (!(await confirm({ description: `Block IP ${ip} permanently?`, variant: 'destructive' }))) return
    try {
      await api.post(`/api/waf/actors/${encodeURIComponent(ip)}/block`)
      fetchData()
      toastSuccess('IP blocked')
    } catch (error) {
      console.error('Failed to block IP:', error)
      toastError('Failed to block IP')
    }
  }

  const handleUnblockIp = async (ip: string) => {
    if (!(await confirm({ description: `Unblock IP ${ip}?` }))) return
    try {
      await api.post(`/api/waf/actors/${encodeURIComponent(ip)}/unblock`)
      fetchData()
      toastSuccess('IP unblocked')
    } catch (error) {
      console.error('Failed to unblock IP:', error)
      toastError('Failed to unblock IP')
    }
  }

  const handleDeleteEvent = async (eventId: string) => {
    try {
      await api.delete(`/api/waf/events/${eventId}`)
      // Drop it from every cached page now (the API caches lists for 15 s).
      queryClient.setQueriesData<WafEvent[]>(
        { queryKey: [...wafKeys.all, 'events'] },
        (prev) => prev?.filter(e => e.id !== eventId),
      )
      setActorEvents(prev => prev.filter(e => e.id !== eventId))
      toastSuccess('Threat event deleted')
    } catch (error) {
      console.error('Failed to delete event:', error)
      toastError('Failed to delete event')
    }
  }

  const handlePurgeEvents = async () => {
    if (!(await confirm({ description: 'Purge ALL threat events? This cannot be undone.', variant: 'destructive' }))) return
    try {
      await api.delete('/api/waf/events')
      queryClient.setQueriesData<WafEvent[]>({ queryKey: [...wafKeys.all, 'events'] }, () => [])
      setEvPage(0)
      refetchEvents()
      toastSuccess('All threat events purged')
    } catch (error) {
      console.error('Failed to purge events:', error)
      toastError('Failed to purge events')
    }
  }

  const handleDeleteActor = async (actorId: string, ip: string) => {
    if (!(await confirm({ description: `Delete threat actor ${ip}? This also removes their events.`, variant: 'destructive' }))) return
    try {
      await api.delete(`/api/waf/actors/${encodeURIComponent(ip)}`)
      setActors(prev => prev.filter(a => a.id !== actorId))
      toastSuccess('Threat actor deleted')
    } catch (error) {
      console.error('Failed to delete actor:', error)
      toastError('Failed to delete actor')
    }
  }

  const handleFirewallBan = async (ip: string) => {
    if (!(await confirm({ description: `Push ${ip} to all connected firewalls? This will block the IP at the network edge.`, variant: 'destructive' }))) return
    try {
      await api.post(`/api/waf/actors/${encodeURIComponent(ip)}/firewall-ban`)
      fetchData()
      toastSuccess('IP pushed to firewalls')
    } catch (error: any) {
      console.error('Failed to firewall ban IP:', error)
      toastError('Failed to firewall ban IP')
    }
  }

  const handleBulkFirewallBan = async () => {
    const selectedIds = Object.keys(actorRowSelection)
    const selectedActors = filteredActors.filter(a => selectedIds.includes(a.ip_address))
    const ips = selectedActors.map(a => a.ip_address)
    if (ips.length === 0) return
    if (!(await confirm({ description: `Push ${ips.length} IP(s) to all connected firewalls? This will block them at the network edge.`, variant: 'destructive' }))) return
    try {
      const res = await api.post('/api/waf/actors/bulk-firewall-ban', { ips })
      setActorRowSelection({})
      fetchData()
      const data = res.data
      if (data.total_errors > 0) {
        toastSuccess(`Pushed ${data.total_pushed} to firewalls (${data.total_errors} errors)`)
      } else {
        toastSuccess(`${ips.length} IPs pushed to firewalls`)
      }
    } catch (error: any) {
      console.error('Failed to bulk firewall ban:', error)
      toastError('Failed to bulk firewall ban')
    }
  }

  const handleBulkUnblock = async () => {
    const selectedIds = Object.keys(actorRowSelection)
    const selectedActors = filteredActors.filter(a => selectedIds.includes(a.ip_address))
    const blockedActors = selectedActors.filter(a => ['temp_blocked', 'perm_blocked', 'firewall_banned'].includes(a.current_status))
    const ips = blockedActors.map(a => a.ip_address)
    if (ips.length === 0) {
      toastError('No blocked actors in selection')
      return
    }
    if (!(await confirm({ description: `Unblock ${ips.length} IP(s)? They will be set back to monitored status.` }))) return
    try {
      await api.post('/api/waf/actors/bulk-unblock', { ips })
      setActorRowSelection({})
      fetchData()
      toastSuccess(`${ips.length} IPs unblocked`)
    } catch (error: any) {
      console.error('Failed to bulk unblock:', error)
      toastError('Failed to bulk unblock')
    }
  }

  const handleBulkDelete = async () => {
    const selectedIds = Object.keys(actorRowSelection)
    const selectedActors = filteredActors.filter(a => selectedIds.includes(a.ip_address))
    const ips = selectedActors.map(a => a.ip_address)
    if (ips.length === 0) return
    if (!(await confirm({ description: `Delete ${ips.length} threat actor(s) and ALL their event history? This cannot be undone.`, variant: 'destructive' }))) return
    try {
      await api.post('/api/waf/actors/bulk-delete', { ips })
      setActorRowSelection({})
      fetchData()
      toastSuccess(`${ips.length} actors deleted`)
    } catch (error: any) {
      console.error('Failed to bulk delete:', error)
      toastError('Failed to bulk delete')
    }
  }

  const toggleActorEvents = async (ip: string) => {
    if (expandedActorIp === ip) {
      setExpandedActorIp(null)
      setActorEvents([])
      return
    }
    setExpandedActorIp(ip)
    setLoadingActorEvents(true)
    try {
      const res = await api.get(`/api/waf/events?client_ip=${encodeURIComponent(ip)}&limit=200`)
      setActorEvents(res.data)
    } catch (error) {
      console.error('Failed to fetch actor events:', error)
      setActorEvents([])
    } finally {
      setLoadingActorEvents(false)
    }
  }

  const handleInvestigateIp = async (ip: string) => {
    setIntelIp(ip)
    setLoadingIntel(true)
    setIntelData(null)
    try {
      const res = await api.get(`/api/honeypot/enrich/${encodeURIComponent(ip)}`)
      setIntelData(res.data)
    } catch (error) {
      console.error('Failed to enrich IP:', error)
    } finally {
      setLoadingIntel(false)
    }
  }

  // ── Filtered data (client-side) ──────────────────────────────

  // Severity, category and a whole IP are filtered by the API; a partial IP narrows this page.
  const filteredEvents = useMemo(() => {
    const ip = evFilterIp.trim()
    if (!ip || ip === evServerIp) return events
    return events.filter(e => e.client_ip.includes(ip))
  }, [events, evFilterIp, evServerIp])

  let filteredActors = actors
  if (actorFilterIp) filteredActors = filteredActors.filter(a => a.ip_address.includes(actorFilterIp))
  if (actorFilterStatus.length > 0) filteredActors = filteredActors.filter(a => actorFilterStatus.includes(a.current_status))

  const toggleFilter = (setter: React.Dispatch<React.SetStateAction<string[]>>, value: string) => {
    setter(prev => prev.includes(value) ? prev.filter(v => v !== value) : [...prev, value])
  }

  // ── Column defs (memoized) ───────────────────────────────────

  const eventColumns = useMemo(
    () => createEventColumns({ onBlock: handleBlockIp, onDelete: handleDeleteEvent, onInvestigate: handleInvestigateIp }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    []
  )

  const actorColumns = useMemo(
    () => createActorColumns({
      onBlock: handleBlockIp,
      onUnblock: handleUnblockIp,
      onFirewallBan: handleFirewallBan,
      onDelete: handleDeleteActor,
      onToggleExpand: toggleActorEvents,
      onInvestigate: handleInvestigateIp,
      expandedIp: expandedActorIp,
      firewallAvailable,
      enableSelection: true,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [expandedActorIp, firewallAvailable]
  )

  const formatDate = (d: string) => {
    try { return new Date(d).toLocaleString() } catch { return d }
  }

  // ── Render ───────────────────────────────────────────────────

  // The honeypot tabs load their own data.
  const isHoneypotTab = activeTab === 'honeypot' || activeTab === 'traps' || activeTab === 'hits'
  // Skeleton and error only while the tab has nothing to show; a refetch is silent.
  const tabHasData = activeTab === 'overview' ? stats !== null : activeTab === 'actors' ? actorsLoaded : true
  const showSkeleton = isHoneypotTab
    ? false
    : activeTab === 'events'
      ? eventsQuery.isPending
      : isLoading && !tabHasData
  const showLoadError = isHoneypotTab
    ? false
    : activeTab === 'events'
      ? eventsQuery.isError && !eventsQuery.data
      : loadError && !tabHasData

  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="Threat Detection"
        description="Monitor threats, events, and manage IP reputation"
      />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as typeof activeTab)}>
        <TabsList>
          {[
            { key: 'overview', label: 'Overview', icon: Shield },
            { key: 'events', label: 'Events', icon: AlertTriangle },
            { key: 'actors', label: 'Actors', icon: Eye },
            { key: 'honeypot', label: 'Honeypot', icon: Bug },
            { key: 'traps', label: 'Traps', icon: Crosshair },
            { key: 'hits', label: 'Hits', icon: Flame },
          ].map((tab) => {
            const Icon = tab.icon
            return (
              <TabsTrigger key={tab.key} value={tab.key}>
                <Icon className="h-4 w-4" />
                <span className="hidden sm:inline">{tab.label}</span>
              </TabsTrigger>
            )
          })}
        </TabsList>
      </Tabs>

      {showSkeleton ? (
        <ContentSkeleton stats={activeTab === 'overview' ? 4 : 0} rows={activeTab === 'overview' ? 3 : 6} />
      ) : showLoadError ? (
        <LoadError what={activeTab === 'overview' ? 'threat statistics' : `threat ${activeTab}`} onRetry={() => { void fetchData() }} />
      ) : activeTab === 'overview' && stats ? (
        <div className="space-y-6">
          {/* Stats Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <StatCard title="Total Events" value={stats.total_events.toLocaleString()} icon={AlertTriangle} />
            <StatCard title="Today" value={stats.events_today.toLocaleString()} icon={Shield} />
            <StatCard title="Threat Actors" value={stats.total_actors} icon={Eye} />
            <StatCard title="Blocked IPs" value={stats.blocked_actors} icon={ShieldBan} tone="danger" />
          </div>

          {/* Severity Breakdown + Top Categories */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-border bg-card p-6">
              <h3 className="text-lg font-semibold mb-4">Severity Breakdown</h3>
              <div className="space-y-3">
                {Object.entries(stats.severity_breakdown).map(([sev, count]) => (
                  <div key={sev} className="flex items-center justify-between">
                    <span className={`text-sm px-2 py-0.5 rounded-full border capitalize ${severityColors[sev] || ''}`}>
                      {sev}
                    </span>
                    <span className="text-sm font-medium">{count}</span>
                  </div>
                ))}
                {Object.keys(stats.severity_breakdown).length === 0 && (
                  <p className="text-sm text-muted-foreground">No events recorded yet</p>
                )}
              </div>
            </div>

            <div className="rounded-xl border border-border bg-card p-6">
              <h3 className="text-lg font-semibold mb-4">Top Categories</h3>
              <div className="space-y-3">
                {stats.top_categories.map((cat) => (
                  <div key={cat.category} className="flex items-center justify-between">
                    <span className={`text-sm px-2 py-0.5 rounded-full capitalize ${categoryColors[cat.category] || 'bg-muted'}`}>
                      {cat.category.replace('_', ' ')}
                    </span>
                    <span className="text-sm font-medium">{cat.count}</span>
                  </div>
                ))}
                {stats.top_categories.length === 0 && (
                  <p className="text-sm text-muted-foreground">No events recorded yet</p>
                )}
              </div>
            </div>
          </div>

          {/* Top Threat Actors */}
          <div className="rounded-xl border border-border bg-card p-6">
            <h3 className="text-lg font-semibold mb-4">Top Threat Actors</h3>
            {stats.top_actors.length === 0 ? (
              <p className="text-sm text-muted-foreground">No threat actors detected yet</p>
            ) : (
              <div className="space-y-2">
                {stats.top_actors.map((actor) => (
                  <div key={actor.ip} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2 border-b border-border last:border-0">
                    <div className="flex min-w-0 items-center gap-3">
                      <IpAddress ip={actor.ip} />
                      <span className={`text-xs px-2 py-0.5 rounded-full ${statusColors[actor.status] || statusColors.monitored}`}>
                        {actor.status.replace('_', ' ')}
                      </span>
                    </div>
                    <div className="flex items-center gap-4">
                      <span className="text-sm text-muted-foreground">{actor.events} events</span>
                      <span className="text-sm font-medium">Score: {actor.score}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

      ) : activeTab === 'events' ? (
        <DataTable
          columns={eventColumns}
          data={filteredEvents}
          pageSize={25}
          emptyMessage="No threat events found"
          emptyIcon={<ShieldCheck className="h-10 w-10 text-green-600 dark:text-green-400 opacity-50" />}
          toolbar={
            <div className="flex flex-col sm:flex-row gap-3 items-start sm:items-center justify-between">
              <div className="flex flex-wrap gap-2 items-center">
                <div className="relative">
                  <Search className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                  <Input
                    value={evFilterIp}
                    onChange={(e) => setEvFilterIp(e.target.value)}
                    placeholder="Filter by IP..."
                    className="w-44 pl-8 h-9 text-sm"
                  />
                </div>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="outline"
                      size="lg"
                      className={evFilterSeverity ? undefined : 'text-muted-foreground'}
                      title="Filter by severity"
                    >
                      {SEVERITY_OPTIONS.find(o => o.v === evFilterSeverity)?.l ?? 'All Severities'}
                      <ChevronDown />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start" className="w-44">
                    <DropdownMenuRadioGroup
                      value={evFilterSeverity || ANY}
                      onValueChange={(v) => setEvFilterSeverity(v === ANY ? '' : v)}
                    >
                      <DropdownMenuRadioItem value={ANY}>All Severities</DropdownMenuRadioItem>
                      {SEVERITY_OPTIONS.map(o => (
                        <DropdownMenuRadioItem key={o.v} value={o.v}>{o.l}</DropdownMenuRadioItem>
                      ))}
                    </DropdownMenuRadioGroup>
                  </DropdownMenuContent>
                </DropdownMenu>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="outline"
                      size="lg"
                      className={evFilterCategory ? undefined : 'text-muted-foreground'}
                      title="Filter by category"
                    >
                      {CATEGORY_OPTIONS.find(o => o.v === evFilterCategory)?.l ?? 'All Categories'}
                      <ChevronDown />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="start" className="max-h-64 w-48">
                    <DropdownMenuRadioGroup
                      value={evFilterCategory || ANY}
                      onValueChange={(v) => setEvFilterCategory(v === ANY ? '' : v)}
                    >
                      <DropdownMenuRadioItem value={ANY}>All Categories</DropdownMenuRadioItem>
                      {CATEGORY_OPTIONS.map(o => (
                        <DropdownMenuRadioItem key={o.v} value={o.v}>{o.l}</DropdownMenuRadioItem>
                      ))}
                    </DropdownMenuRadioGroup>
                  </DropdownMenuContent>
                </DropdownMenu>
                {(evFilterIp || evFilterSeverity || evFilterCategory) && (
                  <Button
                    variant="ghost"
                    size="lg"
                    onClick={() => { setEvFilterIp(''); setEvFilterSeverity(''); setEvFilterCategory('') }}
                  >
                    <X /> Clear
                  </Button>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {(evPage > 0 || evHasNextPage) && (
                  <>
                    <span className="text-sm text-muted-foreground tabular-nums">
                      {evPage * EVENTS_PAGE + 1}–{evPage * EVENTS_PAGE + events.length}
                    </span>
                    <Button
                      variant="outline"
                      size="lg"
                      onClick={() => setEvPage(Math.max(0, evPage - 1))}
                      disabled={evPage === 0 || eventsQuery.isFetching}
                      title="Newer events"
                    >
                      Newer
                    </Button>
                    <Button
                      variant="outline"
                      size="lg"
                      onClick={() => setEvPage(evPage + 1)}
                      disabled={!evHasNextPage || eventsQuery.isFetching}
                      title="Older events"
                    >
                      Older
                    </Button>
                  </>
                )}
                <Button
                  variant="destructive"
                  size="lg"
                  onClick={handlePurgeEvents}
                >
                  <Trash2 />
                  Purge All
                </Button>
              </div>
            </div>
          }
        />

      ) : (activeTab === 'honeypot' || activeTab === 'traps' || activeTab === 'hits') ? (
        <HoneypotTabs
          activeSubTab={activeTab === 'honeypot' ? 'overview' : activeTab}
          onInvestigateIp={handleInvestigateIp}
        />

      ) : activeTab === 'actors' ? (
        <DataTable
          columns={actorColumns}
          data={filteredActors}
          pageSize={25}
          emptyMessage="No threat actors tracked"
          emptyIcon={<ShieldCheck className="h-10 w-10 text-green-600 dark:text-green-400 opacity-50" />}
          expandedRowId={expandedActorIp}
          getRowExpansionId={(actor) => actor.ip_address}
          enableRowSelection
          rowSelection={actorRowSelection}
          onRowSelectionChange={setActorRowSelection}
          getRowId={(actor) => actor.ip_address}
          renderSubRow={(actor) => {
            if (actor.ip_address !== expandedActorIp) return null
            return (
              <div className="p-4 bg-muted/30 border-t border-border">
                {loadingActorEvents ? (
                  <div className="flex items-center gap-2 text-sm text-muted-foreground py-4 justify-center">
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Loading events...
                  </div>
                ) : actorEvents.length === 0 ? (
                  <p className="text-sm text-muted-foreground py-4 text-center">No events found for this actor</p>
                ) : (
                  <div className="space-y-1">
                    <p className="text-xs font-medium text-muted-foreground mb-2">
                      Events for {actor.ip_address} ({actorEvents.length})
                    </p>
                    <div className="max-h-72 overflow-y-auto space-y-1">
                      {actorEvents.map((event) => (
                        <div key={event.id} className="flex items-center justify-between gap-3 rounded-lg bg-background px-3 py-2 text-xs border border-border/50">
                          <div className="flex items-center gap-2 min-w-0 flex-1 flex-wrap">
                            <span className="text-muted-foreground shrink-0">
                              {formatDate(event.timestamp)}
                            </span>
                            {event.host && (
                              <span className="flex items-center gap-1 px-1.5 py-0.5 rounded bg-brand/10 text-brand border border-brand/20 shrink-0">
                                <Globe className="h-3 w-3" />
                                {event.host}
                              </span>
                            )}
                            <span className={`px-1.5 py-0.5 rounded capitalize shrink-0 ${
                              categoryColors[event.category] || 'bg-muted'
                            }`}>
                              {event.category.replace(/_/g, ' ')}
                            </span>
                            <span className={`px-1.5 py-0.5 rounded border capitalize shrink-0 ${
                              severityColors[event.severity] || severityColors.medium
                            }`}>
                              {event.severity}
                            </span>
                            {event.rule_name && (
                              <span className="text-muted-foreground truncate" title={event.rule_name}>
                                {event.rule_name}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            {event.request_uri && (
                              <code className="text-muted-foreground truncate max-w-48 hidden lg:block" title={`${event.request_method} ${event.request_uri}`}>
                                {event.request_method} {event.request_uri}
                              </code>
                            )}
                            <Button
                              variant="ghost"
                              size="icon-xs"
                              className="text-red-600 hover:text-red-600 dark:text-red-400"
                              onClick={() => handleDeleteEvent(event.id)}
                              title="Delete event"
                              aria-label="Delete event"
                            >
                              <Trash2 />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )
          }}
          toolbar={
            <div className="flex flex-col sm:flex-row gap-3 items-start sm:items-center">
              <div className="relative">
                <Search className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={actorFilterIp}
                  onChange={(e) => setActorFilterIp(e.target.value)}
                  placeholder="Filter by IP..."
                  className="w-44 pl-8 h-9 text-sm"
                />
              </div>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    variant="outline"
                    size="lg"
                    className={actorFilterStatus.length > 0 ? undefined : 'text-muted-foreground'}
                    title="Filter by status"
                  >
                    {actorFilterStatus.length === 0 ? 'All Statuses' : `${actorFilterStatus.length} selected`}
                    <ChevronDown />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="start" className="w-48">
                  {[{v:'monitored',l:'Monitored'},{v:'warned',l:'Warned'},{v:'temp_blocked',l:'Temp Blocked'},{v:'perm_blocked',l:'Perm Blocked'},{v:'firewall_banned',l:'Firewall Banned'}].map(o => (
                    <DropdownMenuCheckboxItem
                      key={o.v}
                      checked={actorFilterStatus.includes(o.v)}
                      onCheckedChange={() => toggleFilter(setActorFilterStatus, o.v)}
                      onSelect={(e) => e.preventDefault()}
                    >
                      {o.l}
                    </DropdownMenuCheckboxItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
              {(actorFilterIp || actorFilterStatus.length > 0) && (
                <Button
                  variant="ghost"
                  size="lg"
                  onClick={() => { setActorFilterIp(''); setActorFilterStatus([]) }}
                >
                  <X /> Clear
                </Button>
              )}
              {/* Bulk FW Ban button */}
              {firewallAvailable && Object.keys(actorRowSelection).length > 0 && (
                <Button
                  variant="outline"
                  size="lg"
                  className="ml-auto"
                  onClick={handleBulkFirewallBan}
                >
                  <Flame />
                  FW Ban ({Object.keys(actorRowSelection).length})
                </Button>
              )}
              {/* Bulk Unblock button */}
              {Object.keys(actorRowSelection).length > 0 && (
                <Button
                  variant="outline"
                  size="lg"
                  className={!firewallAvailable ? 'ml-auto' : undefined}
                  onClick={handleBulkUnblock}
                >
                  <Unlock />
                  Unblock ({Object.keys(actorRowSelection).length})
                </Button>
              )}
              {/* Bulk Delete button */}
              {Object.keys(actorRowSelection).length > 0 && (
                <Button
                  variant="destructive"
                  size="lg"
                  onClick={handleBulkDelete}
                >
                  <Trash2 />
                  Delete ({Object.keys(actorRowSelection).length})
                </Button>
              )}
            </div>
          }
        />
      ) : null}

      {/* ── IP Intel Slide-out Panel ── */}
      {/* Portalled to document.body: rendered in place, an ancestor's containing block
          left this fixed panel offset from the top of the window instead of filling it. */}
      {intelIp && typeof document !== 'undefined' && createPortal((
        <div className="fixed inset-y-0 right-0 z-50 w-full max-w-md bg-background border-l shadow-2xl overflow-y-auto">
          <div className="sticky top-0 bg-background border-b px-4 py-3 flex items-center justify-between z-10">
            <h3 className="font-semibold flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              IP Intelligence: <code className="text-sm">{intelIp}</code>
            </h3>
            <div className="flex items-center gap-1">
              <Button variant="ghost" size="icon" onClick={() => handleInvestigateIp(intelIp)} title="Refresh" aria-label="Refresh">
                <RefreshCw className="h-4 w-4" />
              </Button>
              <Button variant="ghost" size="icon" onClick={() => { setIntelIp(null); setIntelData(null) }} aria-label="Close">
                <X className="h-4 w-4" />
              </Button>
            </div>
          </div>

          <div className="p-4 space-y-4">
            {loadingIntel ? (
              <div className="flex items-center justify-center py-20">
                <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                <span className="ml-2 text-sm text-muted-foreground">Enriching IP data...</span>
              </div>
            ) : intelData ? (
              <>
                {/* Location */}
                <div className="bg-card border rounded-lg p-4">
                  <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                    <Globe className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" /> Location
                  </h4>
                  <div className="space-y-2 text-sm">
                    <IntelRow label="Country" value={intelData.country_name ? `${intelData.country_name} (${intelData.country_code})` : null} />
                    <IntelRow label="Region" value={intelData.region} />
                    <IntelRow label="City" value={intelData.city} />
                    <IntelRow label="Timezone" value={intelData.timezone} />
                    <IntelRow label="Coordinates" value={
                      intelData.latitude && intelData.longitude
                        ? `${intelData.latitude}, ${intelData.longitude}`
                        : null
                    } />
                  </div>
                </div>

                {/* Network */}
                <div className="bg-card border rounded-lg p-4">
                  <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                    <Shield className="h-3.5 w-3.5 text-brand-2" /> Network
                  </h4>
                  <div className="space-y-2 text-sm">
                    <IntelRow label="ISP" value={intelData.isp} />
                    <IntelRow label="Organization" value={intelData.org} />
                    <IntelRow label="ASN" value={intelData.asn} mono />
                    <IntelRow label="AS Name" value={intelData.as_name} />
                    <IntelRow label="Reverse DNS" value={intelData.reverse_dns} mono />
                  </div>
                </div>

                {/* Reputation */}
                <div className="bg-card border rounded-lg p-4">
                  <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                    <AlertTriangle className="h-3.5 w-3.5 text-amber-700 dark:text-amber-400" /> Reputation
                  </h4>
                  <div className="space-y-2 text-sm">
                    {intelData.abuse_score !== null && intelData.abuse_score !== undefined ? (
                      <>
                        <div className="flex items-center justify-between">
                          <span className="text-muted-foreground">Abuse Score</span>
                          <span className={`font-bold ${
                            intelData.abuse_score > 75 ? 'text-red-600 dark:text-red-400' :
                            intelData.abuse_score > 50 ? 'text-orange-700 dark:text-orange-400' :
                            intelData.abuse_score > 25 ? 'text-yellow-700 dark:text-yellow-400' : 'text-green-600 dark:text-green-400'
                          }`}>
                            {intelData.abuse_score}%
                          </span>
                        </div>
                        <IntelRow label="Reports" value={String(intelData.abuse_reports ?? 0)} />
                      </>
                    ) : (
                      <p className="text-xs text-muted-foreground">AbuseIPDB unavailable (set API key in Settings)</p>
                    )}
                  </div>
                </div>

                {/* Indicators */}
                <div className="bg-card border rounded-lg p-4">
                  <h4 className="text-sm font-semibold mb-3 flex items-center gap-2">
                    <Crosshair className="h-3.5 w-3.5 text-red-600 dark:text-red-400" /> Indicators
                  </h4>
                  <div className="flex flex-wrap gap-2">
                    <IntelFlag label="Tor" value={intelData.is_tor} />
                    <IntelFlag label="Proxy" value={intelData.is_proxy} />
                    <IntelFlag label="VPN" value={intelData.is_vpn} />
                    <IntelFlag label="Datacenter" value={intelData.is_datacenter} />
                    <IntelFlag label="Crawler" value={intelData.is_crawler} />
                  </div>
                  {intelData.enriched_at && (
                    <p className="text-xs text-muted-foreground mt-3">Enriched: {formatDate(intelData.enriched_at)}</p>
                  )}
                </div>
              </>
            ) : (
              <p className="text-sm text-muted-foreground text-center py-10">Failed to load intelligence data</p>
            )}
          </div>
        </div>
      ), document.body)}
    </div>
  )
}

// ── Helper Components ───────────────────────────────────────

function IntelRow({ label, value, mono }: { label: string; value: string | null; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <span className="text-muted-foreground shrink-0">{label}</span>
      <span className={`text-right truncate ${mono ? 'font-mono text-xs' : ''} ${value ? '' : 'text-muted-foreground/50 italic'}`}>
        {value || 'Unknown'}
      </span>
    </div>
  )
}

function IntelFlag({ label, value }: { label: string; value: boolean | null }) {
  if (value === null || value === undefined) {
    return <span className="text-xs px-2 py-1 rounded-full bg-muted text-muted-foreground">{label}: ?</span>
  }
  return (
    <span className={`text-xs px-2 py-1 rounded-full font-medium ${
      value
        ? 'bg-red-500/10 text-red-600 dark:text-red-400 border border-red-500/20'
        : 'bg-green-500/10 text-green-600 dark:text-green-400 border border-green-500/20'
    }`}>
      {label}: {value ? 'Yes' : 'No'}
    </span>
  )
}
