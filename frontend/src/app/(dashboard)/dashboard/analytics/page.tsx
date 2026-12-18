'use client'

import { useState, useEffect, useCallback } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  Activity,
  Users,
  AlertTriangle,
  RefreshCw,
  Zap,
  BarChart3,
  TrendingUp,
  Shield,
  Gauge,
} from 'lucide-react'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import api from '@/lib/api'
import { useAllProxyHosts } from '@/lib/queries/proxy-hosts'
import { analyticsKeys } from '@/lib/queries/keys'
import { OverviewTab } from '@/components/analytics/overview-tab'
import { TrafficTab } from '@/components/analytics/traffic-tab'
import { SecurityTab } from '@/components/analytics/security-tab'
import { PerformanceTab } from '@/components/analytics/performance-tab'
import { LogsTab } from '@/components/analytics/logs-tab'
import { TrendsTab, type TrendsData } from '@/components/analytics/trends-tab'
import { FileText } from 'lucide-react'
import { PageHeader } from '@/components/page-header'
import { BarChart3 as HeaderIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { InternalTrafficSwitch } from '@/components/traffic/internal-traffic-switch'
import { useIncludeInternal } from '@/lib/use-include-internal'

const PERIODS = ['24h', '7d', '30d', '90d'] as const
type Period = (typeof PERIODS)[number]
/** Select items can't have an empty value; this stands for "all hosts" ('' in state). */
const ALL_HOSTS = '__all__'

interface AnalyticsDashboard {
  total_requests: number
  total_unique_visitors: number
  total_bytes_transferred: number
  avg_response_time: number | null
  error_rate: number
  requests_change_percent: number | null
  visitors_change_percent: number | null
  time_series: Array<{
    timestamp: string
    requests: number
    unique_visitors: number
    bytes_sent: number
    bytes_received: number
    avg_response_time: number | null
  }>
  status_breakdown: {
    status_2xx: number
    status_3xx: number
    status_4xx: number
    status_5xx: number
  }
  requests_by_method: Record<string, number>
  top_hosts: Array<{
    host_id: string
    host_name: string
    requests: number
    unique_visitors: number
    bytes_sent: number
    avg_response_time: number | null
    error_rate: number
  }>
  top_pages: Array<{ uri: string; requests: number; avg_response_time: number | null }>
  top_referrers: Array<{ referer: string; requests: number }>
  top_ips: Array<{ ip: string; requests: number; country_code?: string; country_name?: string }>
  hourly_distribution: Array<{ hour: number; requests: number }>
  browser_stats: Array<{ browser: string; requests: number; percentage: number }>
  country_stats: Array<{ country: string; requests: number }>
  errors_by_host: Array<{
    host_id: string
    host_name: string
    total_errors: number
    status_codes: Record<string, number>
  }>
  errors_by_status: Array<{ status: number; count: number }>
}

interface RealtimeStats {
  requests_per_minute: number
  requests_last_5min: number
  active_visitors: number
  recent_errors: number
}

/**
 * The seconds left until the next auto-refresh. Its own component so the once-a-second tick
 * re-renders this label only, not the page's charts (or the Security tab's map).
 */
function RefreshCountdown({ intervalSeconds, lastUpdatedAt }: { intervalSeconds: number; lastUpdatedAt: number }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const tick = setInterval(() => {
      // Nothing refetches while the tab is hidden (React Query pauses), so don't tick either.
      if (document.visibilityState === 'visible') setNow(Date.now())
    }, 1000)
    return () => clearInterval(tick)
  }, [])
  const elapsed = lastUpdatedAt ? Math.floor((now - lastUpdatedAt) / 1000) : 0
  return <>{Math.max(0, intervalSeconds - elapsed)}s</>
}

export default function AnalyticsPage() {
  const [period, setPeriod] = useState<Period>('24h')
  // '' = all hosts. The dashboard endpoint has always accepted proxy_host_id;
  // the UI just never sent it, so every figure was fleet-wide.
  const [selectedHost, setSelectedHost] = useState('')
  // LAN gateway traffic is left out unless switched on; kept in the URL so links keep it.
  const [includeInternal, setIncludeInternal] = useIncludeInternal()
  const { data: hosts = [] } = useAllProxyHosts()
  const selectedHostName =
    hosts.find((h) => h.id === selectedHost)?.domain_names?.[0] ?? null
  // Off by default: the dashboard aggregates can be expensive, and nobody should pay for them
  // every 30 s just by leaving the page open.
  const [autoRefresh, setAutoRefresh] = useState(false)
  const [refreshInterval, setRefreshInterval] = useState(30)
  // React Query pauses refetchInterval while the tab is hidden, so polling stops in the background.
  const pollEvery = autoRefresh ? refreshInterval * 1000 : false

  const dashboardQuery = useQuery({
    queryKey: analyticsKeys.dashboard(period, selectedHost, includeInternal),
    queryFn: async () => {
      const params = new URLSearchParams({ period })
      if (selectedHost) params.set('proxy_host_id', selectedHost)
      if (includeInternal) params.set('include_internal', 'true')
      const response = await api.get<AnalyticsDashboard>(`/api/analytics/dashboard?${params}`)
      return response.data
    },
    // Keep showing the last figures while another period or host loads.
    placeholderData: keepPreviousData,
    refetchInterval: pollEvery,
  })
  const data = dashboardQuery.data ?? null
  const isLoading = dashboardQuery.isPending
  const isRefreshing = dashboardQuery.isFetching
  const refetchDashboard = dashboardQuery.refetch

  // Trends come from the analytics_* rollups, not traffic_logs, so this reaches
  // past the retention window. Its own query because it has a different range
  // (90 days) and a much cheaper cache than the live dashboard.
  const trendsQuery = useQuery({
    queryKey: analyticsKeys.trends(selectedHost, includeInternal),
    queryFn: async () => {
      const params = new URLSearchParams({ days: '90' })
      if (selectedHost) params.set('proxy_host_id', selectedHost)
      if (includeInternal) params.set('include_internal', 'true')
      const response = await api.get<TrendsData>(`/api/analytics/trends?${params}`)
      return response.data
    },
    staleTime: 5 * 60_000,
  })

  // Refreshed with the dashboard (auto-refresh or the Refresh button), not on a timer of its own.
  const realtimeQuery = useQuery({
    queryKey: analyticsKeys.realtime(includeInternal),
    queryFn: async () =>
      (
        await api.get<RealtimeStats>('/api/analytics/realtime', {
          params: includeInternal ? { include_internal: true } : undefined,
        })
      ).data,
    staleTime: 0,
    refetchInterval: pollEvery,
  })
  const realtime = realtimeQuery.data ?? null
  const refetchRealtime = realtimeQuery.refetch

  const refreshAll = useCallback(() => {
    refetchDashboard()
    refetchRealtime()
  }, [refetchDashboard, refetchRealtime])

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  const formatNumber = (num: number) => {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M'
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K'
    return num.toString()
  }

  const formatResponseTime = (ms: number | null) => {
    if (ms === null) return '-'
    if (ms < 1000) return `${Math.round(ms)}ms`
    return `${(ms / 1000).toFixed(2)}s`
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={HeaderIcon}
        title="Analytics"
        description={
          selectedHostName
            ? `Traffic, security, and performance for ${selectedHostName}`
            : 'Traffic, security, and performance across all hosts'
        }
        actions={
          <>
            <Select
              value={selectedHost || ALL_HOSTS}
              onValueChange={(v) => setSelectedHost(v === ALL_HOSTS ? '' : v)}
            >
              <SelectTrigger aria-label="Filter analytics by host" className="max-w-56">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL_HOSTS}>All hosts</SelectItem>
                {hosts.map((h) => (
                  <SelectItem key={h.id} value={h.id}>
                    {h.domain_names?.[0] ?? h.id}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Tabs value={period} onValueChange={(v) => setPeriod(v as Period)}>
              <TabsList aria-label="Period">
                {PERIODS.map((p) => (
                  <TabsTrigger key={p} value={p} className="px-2.5 py-1">
                    {p}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <InternalTrafficSwitch checked={includeInternal} onCheckedChange={setIncludeInternal} />
            <Button
              variant="outline"
              size="lg"
              onClick={refreshAll}
              disabled={isRefreshing}
            >
              <RefreshCw className={isRefreshing ? 'animate-spin' : ''} />
              <span className="hidden sm:inline">Refresh</span>
            </Button>
            <div className="flex h-9 items-center gap-2 rounded-lg border border-input px-3">
              <Switch
                id="analytics-auto-refresh"
                checked={autoRefresh}
                onCheckedChange={setAutoRefresh}
                aria-label="Auto-refresh"
              />
              <label
                htmlFor="analytics-auto-refresh"
                className="text-sm font-medium tabular-nums text-muted-foreground"
              >
                {autoRefresh ? (
                  <RefreshCountdown
                    intervalSeconds={refreshInterval}
                    lastUpdatedAt={Math.max(dashboardQuery.dataUpdatedAt, dashboardQuery.errorUpdatedAt)}
                  />
                ) : (
                  'Auto'
                )}
              </label>
              {autoRefresh && (
                <Select
                  value={String(refreshInterval)}
                  onValueChange={(v) => setRefreshInterval(Number(v))}
                >
                  <SelectTrigger size="sm" aria-label="Auto-refresh interval" className="border-0 px-1.5 text-xs dark:bg-transparent">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="15">15s</SelectItem>
                    <SelectItem value="30">30s</SelectItem>
                    <SelectItem value="60">1m</SelectItem>
                    <SelectItem value="300">5m</SelectItem>
                  </SelectContent>
                </Select>
              )}
            </div>
          </>
        }
      />

      {isLoading ? (
        <ContentSkeleton stats={5} rows={3} />
      ) : !data ? (
        <LoadError what="analytics" onRetry={() => refetchDashboard()} />
      ) : (
        <>
          {/* Real-time Stats Bar */}
          {realtime && (
            <div className="flex flex-wrap items-center gap-4 sm:gap-6 rounded-xl border bg-card px-4 py-3">
              <div className="flex items-center gap-2">
                <div className="h-2 w-2 rounded-full bg-green-500 animate-pulse" />
                <span className="text-sm font-medium">Live</span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Zap className="h-4 w-4 text-yellow-700 dark:text-yellow-400" />
                <span className="text-muted-foreground">Req/min:</span>
                <span className="font-mono font-medium">{realtime.requests_per_minute}</span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Users className="h-4 w-4 text-blue-600 dark:text-blue-400" />
                <span className="text-muted-foreground">Active:</span>
                <span className="font-mono font-medium">{realtime.active_visitors}</span>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Activity className="h-4 w-4 text-green-600 dark:text-green-400" />
                <span className="text-muted-foreground">5 min:</span>
                <span className="font-mono font-medium">{realtime.requests_last_5min}</span>
              </div>
              {realtime.recent_errors > 0 && (
                <div className="flex items-center gap-2 text-sm text-red-600 dark:text-red-400">
                  <AlertTriangle className="h-4 w-4" />
                  <span>{realtime.recent_errors} errors</span>
                </div>
              )}
            </div>
          )}

          {/* Tabbed Content */}
          <Tabs defaultValue="overview" className="space-y-6">
            <TabsList className="w-full justify-start gap-1 max-sm:flex-wrap sm:w-fit">
              <TabsTrigger value="overview" className="shrink-0 gap-1.5">
                <BarChart3 className="h-4 w-4" />
                <span>Overview</span>
              </TabsTrigger>
              <TabsTrigger value="trends" className="shrink-0 gap-1.5">
                <TrendingUp className="h-4 w-4" />
                <span>Trends</span>
              </TabsTrigger>
              <TabsTrigger value="traffic" className="shrink-0 gap-1.5">
                <Activity className="h-4 w-4" />
                <span>Traffic</span>
              </TabsTrigger>
              <TabsTrigger value="logs" className="shrink-0 gap-1.5">
                <FileText className="h-4 w-4" />
                <span>Logs</span>
              </TabsTrigger>
              <TabsTrigger value="security" className="shrink-0 gap-1.5">
                <Shield className="h-4 w-4" />
                <span>Security</span>
              </TabsTrigger>
              <TabsTrigger value="performance" className="shrink-0 gap-1.5">
                <Gauge className="h-4 w-4" />
                <span>Performance</span>
              </TabsTrigger>
            </TabsList>

            <TabsContent value="overview">
              <OverviewTab
                data={data}
                formatNumber={formatNumber}
                formatBytes={formatBytes}
                formatResponseTime={formatResponseTime}
              />
            </TabsContent>

            <TabsContent value="traffic">
              <TrafficTab
                data={data}
                formatNumber={formatNumber}
                formatBytes={formatBytes}
                formatResponseTime={formatResponseTime}
                onSelectHost={setSelectedHost}
              />
            </TabsContent>

            <TabsContent value="trends" className="space-y-6">
              <TrendsTab
                data={trendsQuery.data ?? null}
                isLoading={trendsQuery.isPending}
                failed={trendsQuery.isError && !trendsQuery.data}
                onRetry={() => trendsQuery.refetch()}
                formatNumber={formatNumber}
                formatBytes={formatBytes}
              />
            </TabsContent>

            <TabsContent value="logs">
              <LogsTab
                formatBytes={formatBytes}
                formatResponseTime={formatResponseTime}
                includeInternal={includeInternal}
              />
            </TabsContent>

            <TabsContent value="security">
              <SecurityTab period={period} includeInternal={includeInternal} />
            </TabsContent>

            <TabsContent value="performance">
              <PerformanceTab
                data={data}
                formatNumber={formatNumber}
                formatBytes={formatBytes}
                formatResponseTime={formatResponseTime}
              />
            </TabsContent>
          </Tabs>
        </>
      )}
    </div>
  )
}
