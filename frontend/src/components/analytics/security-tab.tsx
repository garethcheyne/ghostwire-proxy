'use client'

import { useState } from 'react'
import dynamic from 'next/dynamic'
import { useQuery } from '@tanstack/react-query'
import {
  Map as MapIcon,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  AlertTriangle,
  Ban,
  Eye,
} from 'lucide-react'
import {
  BarChart,
  Bar,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Cell,
  PieChart,
  Pie,
} from 'recharts'
import api from '@/lib/api'
import { IpAddress } from '@/components/ip-address'
import { StatCard } from '@/components/stat-card'
import { LoadError } from '@/components/load-state'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useAuthErrors } from '@/lib/queries/dashboard'
import { useWafEvents } from '@/lib/queries/waf'
import { analyticsKeys } from '@/lib/queries/keys'

const GeoHeatmap = dynamic(() => import('@/components/geo-heatmap'), { ssr: false })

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

interface HostThreatData {
  host: string
  total: number
  categories: Record<string, number>
}

const SEVERITY_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#3b82f6',
}

const CATEGORY_COLORS: Record<string, string> = {
  sqli: '#ef4444',
  xss: '#f97316',
  path_traversal: '#eab308',
  rce: '#a855f7',
  scanner: '#3b82f6',
  injection: '#ec4899',
  sensitive_data: '#14b8a6',
  recon: '#6366f1',
  dos: '#f43f5e',
  blocked_ip: '#6b7280',
  origin_bypass: '#fb923c',
  edge_probe: '#38bdf8',
}

const statusColors: Record<string, string> = {
  monitored: 'bg-slate-500/10 text-muted-foreground',
  warned: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400',
  temp_blocked: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  perm_blocked: 'bg-red-500/10 text-red-600 dark:text-red-400',
  firewall_banned: 'bg-purple-500/10 text-brand-2',
}

interface SecurityTabProps {
  period: '24h' | '7d' | '30d' | '90d'
  /** "Show internal traffic" (LAN gateway requests) is on. */
  includeInternal?: boolean
}

export function SecurityTab({ period, includeInternal = false }: SecurityTabProps) {
  const days = period === '24h' ? 1 : period === '7d' ? 7 : period === '30d' ? 30 : 90

  // One query per section, so a slow endpoint (auth errors over 90 days) or a failed one only
  // holds up or blanks its own section.
  const statsQuery = useQuery({
    queryKey: analyticsKeys.security('waf-stats', 'all'),
    queryFn: async () => (await api.get<ThreatStats>('/api/waf/stats')).data,
  })
  const hostsQuery = useQuery({
    queryKey: analyticsKeys.security('threats-by-host', String(days)),
    queryFn: async () =>
      (await api.get<HostThreatData[]>(`/api/waf/threats/by-host?days=${days}`)).data,
  })
  const authQuery = useAuthErrors(period, includeInternal)
  const eventsQuery = useWafEvents({ limit: 10 })

  const stats = statsQuery.data ?? null
  const authErrors = authQuery.data ?? null
  const recentEvents = eventsQuery.data ?? []
  const hostThreats = hostsQuery.data ?? []

  // The map runs two more aggregate scans and loads Leaflet, and sits at the bottom of the tab:
  // only when asked for.
  const [showMap, setShowMap] = useState(false)

  const formatNumber = (num: number) => {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M'
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K'
    return num.toString()
  }

  const severityData = Object.entries(stats?.severity_breakdown ?? {})
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({
      name: name.charAt(0).toUpperCase() + name.slice(1),
      value,
      color: SEVERITY_COLORS[name] || '#6b7280',
    }))

  const categoryData = (stats?.top_categories ?? [])
    .filter(c => c.count > 0)
    .map(c => ({
      category: c.category.replace(/_/g, ' '),
      rawCategory: c.category,
      count: c.count,
    }))

  // Build stacked bar data for hosts under attack
  const hostChartData = hostThreats.slice(0, 10).map(h => {
    const shortHost = h.host.replace(/\.err403\.com$/, '')
    const entry: Record<string, string | number> = { host: shortHost, total: h.total }
    for (const [cat, count] of Object.entries(h.categories)) {
      entry[cat] = count
    }
    return entry
  })

  // Collect all unique categories across hosts
  const allCategories = Array.from(
    new Set(hostThreats.flatMap(h => Object.keys(h.categories)))
  )

  return (
    <div className="space-y-6">
      {!stats ? (
        statsQuery.isPending ? (
          <div className="space-y-6" aria-busy="true" aria-label="Loading threat statistics">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-5">
              {Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-24 rounded-xl sm:h-32" />)}
            </div>
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <Skeleton className="h-[290px] rounded-xl" />
              <Skeleton className="h-[290px] rounded-xl" />
            </div>
          </div>
        ) : (
          <LoadError what="threat statistics" onRetry={() => { void statsQuery.refetch() }} />
        )
      ) : (
      <>
      {/* Threat Stats Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-5">
        <StatCard title="Total Threats" value={formatNumber(stats.total_events)} icon={Shield} description="all time" />
        <StatCard title="Today" value={formatNumber(stats.events_today)} icon={ShieldAlert} tone="warning" description="events detected" />
        <StatCard title="This Week" value={formatNumber(stats.events_this_week)} icon={AlertTriangle} tone="warning" description="events detected" />
        <StatCard title="Threat Actors" value={formatNumber(stats.total_actors)} icon={Eye} description="unique IPs" />
        <StatCard title="Blocked" value={formatNumber(stats.blocked_actors)} icon={ShieldBan} tone="danger" description="IPs blocked" />
      </div>

      {/* Severity & Category Charts */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Severity Breakdown */}
        <div className="rounded-xl border border-border bg-card p-6">
          <h3 className="font-semibold mb-4">Severity Breakdown</h3>
          <div className="flex items-center gap-6">
            <ResponsiveContainer width="50%" height={200}>
              <PieChart>
                <Pie
                  data={severityData}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={80}
                  paddingAngle={2}
                  dataKey="value"
                >
                  {severityData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value) => formatNumber(Number(value))}
                  contentStyle={{
                    backgroundColor: 'var(--card)',
                    border: '1px solid var(--border)',
                    borderRadius: '8px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="space-y-3">
              {severityData.map((entry) => (
                <div key={entry.name} className="flex items-center gap-3">
                  <div className="h-3 w-3 rounded-full" style={{ backgroundColor: entry.color }} />
                  <div>
                    <p className="text-sm font-medium">{entry.name}</p>
                    <p className="text-xs text-muted-foreground">{formatNumber(entry.value)} events</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Attack Categories */}
        <div className="rounded-xl border border-border bg-card p-6">
          <h3 className="font-semibold mb-4">Attack Categories</h3>
          {categoryData.length === 0 ? (
            <div className="flex h-[200px] items-center justify-center text-muted-foreground">
              <ShieldCheck className="h-8 w-8 mr-2" />
              No threats detected
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={categoryData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
                <XAxis type="number" tick={{ fontSize: 12 }} />
                <YAxis
                  dataKey="category"
                  type="category"
                  tick={{ fontSize: 11 }}
                  width={100}
                  tickFormatter={(v: string) => v.charAt(0).toUpperCase() + v.slice(1)}
                />
                <Tooltip
                  formatter={(value) => formatNumber(Number(value))}
                  contentStyle={{
                    backgroundColor: 'var(--card)',
                    border: '1px solid var(--border)',
                    borderRadius: '8px',
                  }}
                />
                <Bar dataKey="count" radius={[0, 4, 4, 0]}>
                  {categoryData.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={CATEGORY_COLORS[entry.rawCategory] || '#6b7280'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>
      </>
      )}

      {/* Hosts Under Attack */}
      {hostsQuery.isPending ? (
        <Skeleton className="h-[300px] rounded-xl" aria-label="Loading most targeted hosts" />
      ) : hostsQuery.isError && !hostsQuery.data ? (
        <LoadError what="most targeted hosts" onRetry={() => { void hostsQuery.refetch() }} />
      ) : hostChartData.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-muted-foreground" />
              <h3 className="font-semibold">Most Targeted Hosts</h3>
            </div>
            <span className="text-xs text-muted-foreground">Last {days} {days === 1 ? 'day' : 'days'}</span>
          </div>
          <ResponsiveContainer width="100%" height={Math.max(220, hostChartData.length * 36)}>
            <BarChart data={hostChartData} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
              <XAxis type="number" tick={{ fontSize: 12 }} />
              <YAxis
                dataKey="host"
                type="category"
                tick={{ fontSize: 11 }}
                width={120}
              />
              <Tooltip
                formatter={(value, name) => [formatNumber(Number(value)), String(name).replace(/_/g, ' ')]}
                contentStyle={{
                  backgroundColor: 'var(--card)',
                  border: '1px solid var(--border)',
                  borderRadius: '8px',
                }}
              />
              {allCategories.map((cat) => (
                <Bar
                  key={cat}
                  dataKey={cat}
                  stackId="threats"
                  fill={CATEGORY_COLORS[cat] || '#6b7280'}
                  radius={allCategories.indexOf(cat) === allCategories.length - 1 ? [0, 4, 4, 0] : undefined}
                  name={cat.replace(/_/g, ' ')}
                />
              ))}
            </BarChart>
          </ResponsiveContainer>
          <div className="flex flex-wrap gap-3 mt-3 justify-center">
            {allCategories.map((cat) => (
              <div key={cat} className="flex items-center gap-1.5 text-xs">
                <div className="h-2.5 w-2.5 rounded-sm" style={{ backgroundColor: CATEGORY_COLORS[cat] || '#6b7280' }} />
                <span className="text-muted-foreground">{cat.replace(/_/g, ' ')}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Auth Errors & Top Threat Actors */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Auth Errors */}
        {!authErrors ? (
          authQuery.isPending ? (
            <Skeleton className="h-[280px] rounded-xl" aria-label="Loading authentication errors" />
          ) : (
            <LoadError what="authentication errors" onRetry={() => { void authQuery.refetch() }} />
          )
        ) : (
          <div className="rounded-xl border border-border bg-card p-6">
            <div className="flex items-center gap-2 mb-4">
              <Ban className="h-5 w-5 text-muted-foreground" />
              <h3 className="font-semibold">Authentication Errors</h3>
            </div>
            <div className="grid grid-cols-2 gap-4 mb-4">
              <StatCard title="401 Unauthorized" value={formatNumber(authErrors.summary.total_401)} tone="danger" />
              <StatCard title="403 Forbidden" value={formatNumber(authErrors.summary.total_403)} tone="warning" />
            </div>
            {authErrors.top_offenders.length > 0 && (
              <>
                <p className="text-xs font-medium text-muted-foreground mb-2 uppercase tracking-wider">Top Offending IPs</p>
                <div className="space-y-2">
                  {authErrors.top_offenders.slice(0, 5).map((item, idx) => {
                    const maxCount = authErrors.top_offenders[0]?.count || 1
                    const pct = (item.count / maxCount) * 100
                    return (
                      <div key={idx} className="flex items-center gap-3">
                        <div className="w-32 truncate">
                          <IpAddress ip={item.ip} />
                        </div>
                        <div className="flex-1 h-2 rounded-full bg-muted overflow-hidden">
                          <div className="h-full rounded-full bg-red-500 transition-all" style={{ width: `${pct}%` }} />
                        </div>
                        <span className="text-xs font-mono text-muted-foreground w-12 text-right">{item.count}</span>
                      </div>
                    )
                  })}
                </div>
              </>
            )}
          </div>
        )}

        {/* Top Threat Actors */}
        <div className="rounded-xl border border-border bg-card p-6">
          <div className="flex items-center gap-2 mb-4">
            <ShieldAlert className="h-5 w-5 text-muted-foreground" />
            <h3 className="font-semibold">Top Threat Actors</h3>
          </div>
          {!stats ? (
            statsQuery.isPending ? (
              <div className="space-y-3" aria-busy="true">
                {Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-5" />)}
              </div>
            ) : (
              <div className="flex h-32 items-center justify-center text-muted-foreground text-sm">
                Couldn&apos;t load threat actors
              </div>
            )
          ) : stats.top_actors.length === 0 ? (
            <div className="flex h-32 items-center justify-center text-muted-foreground text-sm">
              No threat actors detected
            </div>
          ) : (
            <div className="space-y-3">
              {stats.top_actors.slice(0, 8).map((actor, idx) => (
                <div key={idx} className="flex items-center gap-3">
                  <span className="text-xs text-muted-foreground w-4">{idx + 1}.</span>
                  <div className="flex-1 min-w-0 truncate">
                    <IpAddress ip={actor.ip} />
                  </div>
                  <span className={`text-[10px] px-1.5 py-0.5 rounded font-medium ${statusColors[actor.status] || 'bg-slate-500/10 text-muted-foreground'}`}>
                    {actor.status.replace(/_/g, ' ')}
                  </span>
                  <span className="text-xs text-muted-foreground w-16 text-right">{actor.events} events</span>
                  <span className={`text-xs font-mono w-10 text-right font-bold ${
                    actor.score >= 80 ? 'text-red-600 dark:text-red-400' : actor.score >= 50 ? 'text-orange-700 dark:text-orange-400' : actor.score >= 20 ? 'text-yellow-700 dark:text-yellow-400' : 'text-blue-600 dark:text-blue-400'
                  }`}>
                    {actor.score}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Threat Events */}
      <div className="rounded-xl border border-border bg-card p-4 sm:p-6">
        <div className="flex items-center justify-between mb-4">
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-muted-foreground" />
            <h3 className="font-semibold">Recent Threat Events</h3>
          </div>
          <a href="/dashboard/threats" className="text-xs text-primary hover:underline">
            View all →
          </a>
        </div>
        {eventsQuery.isPending ? (
          <div className="space-y-2" aria-busy="true" aria-label="Loading recent threat events">
            {Array.from({ length: 5 }, (_, i) => <Skeleton key={i} className="h-8" />)}
          </div>
        ) : eventsQuery.isError && !eventsQuery.data ? (
          <LoadError what="recent threat events" onRetry={() => { void eventsQuery.refetch() }} />
        ) : recentEvents.length === 0 ? (
          <div className="flex h-24 items-center justify-center text-muted-foreground text-sm">
            <ShieldCheck className="h-5 w-5 mr-2" />
            No recent threats
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-border">
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Time</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">IP</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Category</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Severity</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Host</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Request</th>
                  <th className="px-1.5 py-2 sm:px-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {recentEvents.map((event) => (
                  <tr key={event.id} className="hover:bg-muted/50">
                    <td className="px-1.5 py-2 sm:px-3 text-xs text-muted-foreground md:whitespace-nowrap">
                      {new Date(event.timestamp).toLocaleString(undefined, {
                        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
                      })}
                    </td>
                    <td className="px-3 py-2">
                      <IpAddress ip={event.client_ip} />
                    </td>
                    <td className="px-1.5 py-2 sm:px-3 hidden md:table-cell">
                      <span className="text-xs px-1.5 py-0.5 rounded" style={{
                        backgroundColor: `${CATEGORY_COLORS[event.category] || '#6b7280'}15`,
                        color: CATEGORY_COLORS[event.category] || '#6b7280',
                      }}>
                        {event.category.replace(/_/g, ' ')}
                      </span>
                    </td>
                    <td className="px-3 py-2">
                      <span className="text-xs px-1.5 py-0.5 rounded font-medium" style={{
                        backgroundColor: `${SEVERITY_COLORS[event.severity] || '#6b7280'}15`,
                        color: SEVERITY_COLORS[event.severity] || '#6b7280',
                      }}>
                        {event.severity}
                      </span>
                    </td>
                    <td className="px-1.5 py-2 sm:px-3 hidden md:table-cell">
                      <span className="text-xs px-1.5 py-0.5 rounded bg-cyan-500/10 text-brand">{event.host}</span>
                    </td>
                    <td className="px-1.5 py-2 sm:px-3 hidden md:table-cell">
                      <code className="text-xs font-mono text-muted-foreground truncate max-w-[200px] block">
                        {event.request_method} {event.request_uri}
                      </code>
                    </td>
                    <td className="px-3 py-2">
                      <span className={`text-xs px-1.5 py-0.5 rounded font-medium ${
                        event.action_taken === 'blocked' ? 'bg-red-500/10 text-red-600 dark:text-red-400' : 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400'
                      }`}>
                        {event.action_taken === 'blocked' ? 'Blocked' : 'Logged'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Threat Geographic Map */}
      <div className="rounded-xl border border-border bg-card p-6">
        <div className="flex items-center justify-between gap-4">
          <h3 className="font-semibold">Threat Origin Heatmap</h3>
          {!showMap && (
            <Button variant="outline" onClick={() => setShowMap(true)}>
              <MapIcon /> Show map
            </Button>
          )}
        </div>
        {showMap && (
          <div className="mt-4">
            <GeoHeatmap days={days} showThreats includeInternal={includeInternal} />
          </div>
        )}
      </div>
    </div>
  )
}
