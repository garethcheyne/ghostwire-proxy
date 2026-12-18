'use client'

import { useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'next/navigation'
import {
  Activity,
  Server,
  Database,
  HardDrive,
  Cpu,
  MemoryStick,
  Network,
  RefreshCw,
  CheckCircle2,
  XCircle,
  AlertCircle,
  Clock,
  Container,
  Gauge,
  ArrowUpDown,
  ArrowUpCircle,
} from 'lucide-react'
import {
  AreaChart,
  Area,
  LineChart,
  Line,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts'
import api from '@/lib/api'
import { UpdatesTab } from '@/components/system/updates-tab'
import { PageHeader } from '@/components/page-header'
import { Monitor as HeaderIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { StatCard } from '@/components/stat-card'
import { ContentSkeleton, LoadError } from '@/components/load-state'

interface ServiceHealth {
  status: 'healthy' | 'unhealthy' | 'unknown'
  uptime?: number
  error?: string
  container_status?: string
  process?: boolean
}

interface ContainerInfo {
  name: string
  id?: string
  status: string
  cpu_percent?: number
  memory_used?: number
  memory_limit?: number
  memory_percent?: number
  network_rx_bytes?: number
  network_tx_bytes?: number
  started_at?: string
  uptime?: string
  error?: string
}

interface SystemStatus {
  timestamp: string
  services: Record<string, ServiceHealth>
  resources: {
    cpu: { usage: number; cores: number }
    memory: { used: number; total: number; percent: number; available: number }
    disk: { used: number; total: number; percent: number; free: number }
    network?: {
      bytes_sent_total?: number
      bytes_recv_total?: number
      bytes_sent_rate?: number
      bytes_recv_rate?: number
    }
  }
  containers: ContainerInfo[]
  database: {
    size_bytes?: number
    connections?: number
    table_counts?: Record<string, number>
    error?: string
  }
}

interface MetricsPoint {
  timestamp: string
  cpu_usage?: number
  memory_percent?: number
  memory_used?: number
  disk_percent?: number
  request_count?: number
}

interface ThroughputPoint {
  timestamp: string
  requests: number
  bytes_sent: number
  bytes_received: number
}

export default function SystemMonitorPage() {
  const searchParams = useSearchParams()
  const [activeTab, setActiveTab] = useState<'monitor' | 'updates'>(
    searchParams.get('tab') === 'updates' ? 'updates' : 'monitor'
  )
  const [period, setPeriod] = useState<'1h' | '6h' | '24h' | '7d'>('24h')
  const onMonitor = activeTab === 'monitor'

  // React Query pauses refetchInterval while the tab is hidden, so the status poll stops in the
  // background. Nothing here is fetched while the Updates tab is open.
  const statusQuery = useQuery({
    queryKey: ['system', 'status'],
    queryFn: async () => (await api.get<SystemStatus>('/api/system/status')).data,
    enabled: onMonitor,
    refetchInterval: 60_000,
    staleTime: 30_000,
  })
  const metricsQuery = useQuery({
    queryKey: ['system', 'metrics', period],
    queryFn: async () => (await api.get<MetricsPoint[]>(`/api/system/metrics?period=${period}`)).data,
    enabled: onMonitor,
    placeholderData: keepPreviousData,
  })
  const throughputQuery = useQuery({
    queryKey: ['system', 'throughput', period],
    queryFn: async () =>
      (await api.get<ThroughputPoint[]>(`/api/system/throughput?period=${period}`)).data,
    enabled: onMonitor,
    placeholderData: keepPreviousData,
  })

  const status = statusQuery.data ?? null
  const metrics = metricsQuery.data ?? []
  const throughput = throughputQuery.data ?? []
  const isLoading = statusQuery.isPending
  const error = statusQuery.error
  const isRefreshing = statusQuery.isFetching || metricsQuery.isFetching || throughputQuery.isFetching

  const fetchAllData = () => {
    void statusQuery.refetch()
    void metricsQuery.refetch()
    void throughputQuery.refetch()
  }

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  const formatUptime = (seconds: number) => {
    const days = Math.floor(seconds / 86400)
    const hours = Math.floor((seconds % 86400) / 3600)
    const minutes = Math.floor((seconds % 3600) / 60)

    if (days > 0) return `${days}d ${hours}h`
    if (hours > 0) return `${hours}h ${minutes}m`
    return `${minutes}m`
  }

  const formatTimestamp = (ts: string) => {
    const date = new Date(ts)
    if (period === '1h' || period === '6h') {
      return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    }
    return date.toLocaleDateString([], { month: 'short', day: 'numeric', hour: '2-digit' })
  }

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'healthy':
        return <CheckCircle2 className="h-5 w-5 text-green-600 dark:text-green-400" />
      case 'unhealthy':
        return <XCircle className="h-5 w-5 text-red-600 dark:text-red-400" />
      default:
        return <AlertCircle className="h-5 w-5 text-yellow-700 dark:text-yellow-400" />
    }
  }

  const getStatusColor = (status: string) => {
    switch (status) {
      case 'healthy':
        return 'text-green-600 dark:text-green-400'
      case 'unhealthy':
        return 'text-red-600 dark:text-red-400'
      default:
        return 'text-yellow-700 dark:text-yellow-400'
    }
  }

  const getPercentColor = (percent: number) => {
    if (percent >= 90) return 'text-red-600 dark:text-red-400'
    if (percent >= 70) return 'text-yellow-700 dark:text-yellow-400'
    return 'text-green-600 dark:text-green-400'
  }

  const getProgressColor = (percent: number) => {
    if (percent >= 90) return 'bg-red-500'
    if (percent >= 70) return 'bg-yellow-500'
    return 'bg-green-500'
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={HeaderIcon}
        title="System Monitor"
        description={
          <>
            {activeTab === 'monitor'
              ? 'Real-time system health and resource monitoring'
              : 'Application and container security updates'}
          </>
        }
        actions={
          activeTab === 'monitor' && (
            <>
              <Tabs value={period} onValueChange={(v) => setPeriod(v as typeof period)}>
                <TabsList aria-label="Period">
                  {(['1h', '6h', '24h', '7d'] as const).map((p) => (
                    <TabsTrigger key={p} value={p}>
                      {p}
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
              <Button
                variant="outline"
                size="lg"
                onClick={fetchAllData}
                disabled={isRefreshing || isLoading}
              >
                <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
                Refresh
              </Button>
            </>
          )
        }
      />

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as typeof activeTab)}>
        <TabsList>
          <TabsTrigger value="monitor">
            <Activity />
            Monitor
          </TabsTrigger>
          <TabsTrigger value="updates">
            <ArrowUpCircle />
            Updates
          </TabsTrigger>
        </TabsList>
      </Tabs>

      {/* Updates Tab */}
      {activeTab === 'updates' && <UpdatesTab />}

      {/* Monitor Tab */}
      {activeTab === 'monitor' && isLoading && <ContentSkeleton stats={4} rows={3} />}

      {activeTab === 'monitor' && !isLoading && error && !status && (
        <LoadError what="system status" onRetry={fetchAllData} />
      )}

      {activeTab === 'monitor' && !isLoading && status && (
      <>
      {/* Service Health Cards */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {status && Object.entries(status.services).map(([name, service]) => (
          <div
            key={name}
            className="rounded-xl border bg-card p-4"
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {getStatusIcon(service.status)}
                <span className="font-semibold capitalize">{name}</span>
              </div>
              <span className={`text-xs uppercase ${getStatusColor(service.status)}`}>{service.status}</span>
            </div>
            {service.uptime && (
              <div className="mt-2 flex items-center gap-1 text-xs text-muted-foreground">
                <Clock className="h-3 w-3" />
                Uptime: {formatUptime(service.uptime)}
              </div>
            )}
            {service.error && (
              <p className="mt-2 text-xs text-red-600 dark:text-red-400 truncate" title={service.error}>
                {service.error}
              </p>
            )}
          </div>
        ))}
      </div>

      {/* Resource Usage Overview */}
      {status && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
          {/* CPU */}
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Cpu className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                <span className="font-semibold">CPU</span>
              </div>
              <span className={`text-lg font-bold ${getPercentColor(status.resources.cpu.usage)}`}>
                {status.resources.cpu.usage}%
              </span>
            </div>
            <div className="h-2 rounded-full bg-muted overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${getProgressColor(status.resources.cpu.usage)}`}
                style={{ width: `${status.resources.cpu.usage}%` }}
              />
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              {status.resources.cpu.cores} cores available
            </p>
          </div>

          {/* Memory */}
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <MemoryStick className="h-5 w-5 text-brand-2" />
                <span className="font-semibold">Memory</span>
              </div>
              <span className={`text-lg font-bold ${getPercentColor(status.resources.memory.percent)}`}>
                {status.resources.memory.percent}%
              </span>
            </div>
            <div className="h-2 rounded-full bg-muted overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${getProgressColor(status.resources.memory.percent)}`}
                style={{ width: `${status.resources.memory.percent}%` }}
              />
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              {formatBytes(status.resources.memory.used)} / {formatBytes(status.resources.memory.total)}
            </p>
          </div>

          {/* Disk */}
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <HardDrive className="h-5 w-5 text-orange-700 dark:text-orange-400" />
                <span className="font-semibold">Disk</span>
              </div>
              <span className={`text-lg font-bold ${getPercentColor(status.resources.disk.percent)}`}>
                {status.resources.disk.percent}%
              </span>
            </div>
            <div className="h-2 rounded-full bg-muted overflow-hidden">
              <div
                className={`h-full rounded-full transition-all ${getProgressColor(status.resources.disk.percent)}`}
                style={{ width: `${status.resources.disk.percent}%` }}
              />
            </div>
            <p className="mt-2 text-xs text-muted-foreground">
              {formatBytes(status.resources.disk.free)} free
            </p>
          </div>

          {/* Network */}
          <div className="rounded-xl border border-border bg-card p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Network className="h-5 w-5 text-brand" />
                <span className="font-semibold">Network</span>
              </div>
              <ArrowUpDown className="h-4 w-4 text-muted-foreground" />
            </div>
            {status.resources.network ? (
              <>
                <div className="flex items-center justify-between text-sm">
                  <span className="text-muted-foreground">Sent</span>
                  <span className="font-mono">
                    {formatBytes(status.resources.network.bytes_sent_rate || 0)}/s
                  </span>
                </div>
                <div className="flex items-center justify-between text-sm mt-1">
                  <span className="text-muted-foreground">Recv</span>
                  <span className="font-mono">
                    {formatBytes(status.resources.network.bytes_recv_rate || 0)}/s
                  </span>
                </div>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">No data</p>
            )}
          </div>
        </div>
      )}

      {/* Resource History Chart */}
      {metrics.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-6">
          <h3 className="font-semibold mb-4">Resource Usage Over Time</h3>
          <ResponsiveContainer width="100%" height={300}>
            <AreaChart data={metrics}>
              <defs>
                <linearGradient id="cpuGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="memoryGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#8b5cf6" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#8b5cf6" stopOpacity={0} />
                </linearGradient>
                <linearGradient id="diskGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f97316" stopOpacity={0.3} />
                  <stop offset="95%" stopColor="#f97316" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
              <XAxis
                dataKey="timestamp"
                tickFormatter={formatTimestamp}
                tick={{ fontSize: 12 }}
                className="text-muted-foreground"
              />
              <YAxis
                tick={{ fontSize: 12 }}
                tickFormatter={(v) => `${v}%`}
                domain={[0, 100]}
                className="text-muted-foreground"
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: 'var(--card)',
                  border: '1px solid var(--border)',
                  borderRadius: '8px',
                }}
                labelFormatter={(label) => new Date(label as string | number).toLocaleString()}
                formatter={(value) => [`${(value as number | undefined)?.toFixed(1)}%`]}
              />
              <Legend />
              <Area
                type="monotone"
                dataKey="cpu_usage"
                name="CPU"
                stroke="#3b82f6"
                fill="url(#cpuGradient)"
                strokeWidth={2}
              />
              <Area
                type="monotone"
                dataKey="memory_percent"
                name="Memory"
                stroke="#8b5cf6"
                fill="url(#memoryGradient)"
                strokeWidth={2}
              />
              <Area
                type="monotone"
                dataKey="disk_percent"
                name="Disk"
                stroke="#f97316"
                fill="url(#diskGradient)"
                strokeWidth={2}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Traffic Throughput Chart */}
      {throughput.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-6">
          <h3 className="font-semibold mb-4">Traffic Throughput</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={throughput}>
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" />
              <XAxis
                dataKey="timestamp"
                tickFormatter={formatTimestamp}
                tick={{ fontSize: 12 }}
              />
              <YAxis tick={{ fontSize: 12 }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: 'var(--card)',
                  border: '1px solid var(--border)',
                  borderRadius: '8px',
                }}
                labelFormatter={(label) => new Date(label as string | number).toLocaleString()}
              />
              <Legend />
              <Bar dataKey="requests" name="Requests" fill="#3b82f6" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      {/* Containers Table */}
      {status && status.containers.length > 0 && (
        <div className="rounded-xl border border-border bg-card p-4 sm:p-6">
          <div className="flex items-center gap-2 mb-4">
            <Container className="h-5 w-5 text-muted-foreground" />
            <h3 className="font-semibold">Docker Containers</h3>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead>
                <tr className="border-b border-border">
                  <th className="px-2 py-2 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    Container
                  </th>
                  <th className="px-2 py-2 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden sm:table-cell">
                    Status
                  </th>
                  <th className="px-2 py-2 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    CPU
                  </th>
                  <th className="px-2 py-2 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground">
                    Memory
                  </th>
                  <th className="px-2 py-2 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                    Network I/O
                  </th>
                  <th className="px-2 py-2 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                    Uptime
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {status.containers.map((container) => (
                  <tr key={container.name} className="hover:bg-muted/50">
                    <td className="px-2 py-3 sm:px-4">
                      <div className="flex flex-wrap items-center gap-x-2">
                        <Container className="h-4 w-4 shrink-0 text-muted-foreground max-sm:hidden" />
                        {/* Phones: the status column is hidden, so a dot beside the name says it. */}
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full sm:hidden ${container.status === 'running' ? 'bg-green-500' : 'bg-red-500'}`}
                          title={container.status}
                        />
                        <span className="min-w-0 font-medium break-all">{container.name}</span>
                        {container.id && (
                          <span className="text-xs text-muted-foreground font-mono">
                            {container.id}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-2 py-3 sm:px-4 hidden sm:table-cell">
                      <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-xs font-medium ${
                        container.status === 'running'
                          ? 'bg-green-500/10 text-green-600 dark:text-green-400'
                          : container.status === 'exited'
                          ? 'bg-red-500/10 text-red-600 dark:text-red-400'
                          : 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400'
                      }`}>
                        <span className={`h-1.5 w-1.5 rounded-full ${
                          container.status === 'running' ? 'bg-green-500' : 'bg-red-500'
                        }`} />
                        {container.status}
                      </span>
                    </td>
                    <td className="px-2 py-3 sm:px-4 text-right">
                      {container.cpu_percent !== undefined ? (
                        <span className={`font-mono ${getPercentColor(container.cpu_percent)}`}>
                          {container.cpu_percent.toFixed(1)}%
                        </span>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </td>
                    <td className="px-2 py-3 sm:px-4 text-right">
                      {container.memory_used !== undefined ? (
                        <div>
                          <span className="font-mono">{formatBytes(container.memory_used)}</span>
                          {container.memory_limit && container.memory_limit > 0 && (
                            <span className="text-xs text-muted-foreground ml-1 max-sm:hidden">
                              / {formatBytes(container.memory_limit)}
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </td>
                    <td className="px-2 py-3 sm:px-4 text-right hidden md:table-cell">
                      {container.network_rx_bytes !== undefined ? (
                        <div className="text-xs font-mono">
                          <span className="text-green-600 dark:text-green-400">{formatBytes(container.network_rx_bytes)}</span>
                          <span className="text-muted-foreground mx-1">/</span>
                          <span className="text-blue-600 dark:text-blue-400">{formatBytes(container.network_tx_bytes || 0)}</span>
                        </div>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </td>
                    <td className="px-2 py-3 sm:px-4 text-right hidden md:table-cell">
                      {container.uptime ? (
                        <span className="text-sm text-muted-foreground">{container.uptime}</span>
                      ) : (
                        <span className="text-muted-foreground">-</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Database Stats */}
      {status && status.database && !status.database.error && (
        <div className="space-y-3">
          <div className="flex items-center gap-2">
            <Database className="h-5 w-5 text-muted-foreground" />
            <h3 className="font-semibold">Database Statistics</h3>
          </div>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <StatCard
              title="Database Size"
              value={formatBytes(status.database.size_bytes || 0)}
              icon={HardDrive}
            />
            <StatCard
              title="Active Connections"
              value={status.database.connections || 0}
              icon={Network}
            />
            <div className="rounded-xl border bg-card p-4 sm:p-6">
              <p className="text-xs font-medium text-muted-foreground sm:text-sm">Table Counts</p>
              <div className="mt-2 space-y-1">
                {status.database.table_counts &&
                  Object.entries(status.database.table_counts)
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 4)
                    .map(([table, count]) => (
                      <div key={table} className="flex items-center justify-between text-sm">
                        <span className="text-muted-foreground">{table}</span>
                        <span className="font-mono">{count.toLocaleString()}</span>
                      </div>
                    ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Empty State for Metrics */}
      {metrics.length === 0 && !isLoading && (
        <div className="rounded-xl border border-dashed bg-card p-8 text-center">
          <Gauge className="h-12 w-12 text-muted-foreground mx-auto mb-4" />
          <h3 className="font-semibold mb-2">No Historical Metrics</h3>
          <p className="text-sm text-muted-foreground mb-4">
            System metrics are collected periodically. Data will appear here once collection begins.
          </p>
          <Button
            size="lg"
            onClick={async () => {
              try {
                await api.post('/api/system/collect')
                await metricsQuery.refetch()
              } catch (err) {
                console.error('Failed to trigger collection:', err)
              }
            }}
          >
            Collect Metrics Now
          </Button>
        </div>
      )}
      </>
      )}
    </div>
  )
}
