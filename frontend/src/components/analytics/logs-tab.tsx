'use client'

import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useProxyHosts } from '@/lib/queries/proxy-hosts'
import { useTrafficStats } from '@/lib/queries/dashboard'
import { useTrafficLogs, LOGS_RANGES, type LogsRange } from '@/lib/queries/traffic'
import { useDebounced } from '@/lib/use-debounced'
import { trafficKeys, proxyHostKeys } from '@/lib/queries/keys'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  Activity,
  Search,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Clock,
  Globe,
  Trash2,
  FileText,
} from 'lucide-react'
import api from '@/lib/api'
import { useConfirm } from '@/components/confirm-dialog'
import { IpAddress } from '@/components/ip-address'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { StatCard } from '@/components/stat-card'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { Modal, ModalBody } from '@/components/ui/modal'
import type { TrafficLog, ProxyHost } from '@/types'

interface TrafficStats {
  requests_today: number
  requests_this_week: number
  total_bytes_sent: number
  total_bytes_received: number
  avg_response_time: number
}

interface LogsTabProps {
  formatBytes: (bytes: number) => string
  formatResponseTime: (ms: number | null) => string
  /** "Show internal traffic" (LAN gateway requests) is on. */
  includeInternal?: boolean
}

export function LogsTab({ formatBytes, formatResponseTime, includeInternal = false }: LogsTabProps) {
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // Filters
  const [searchQuery, setSearchQuery] = useState('')
  const debouncedSearch = useDebounced(searchQuery)
  const [selectedHost, setSelectedHost] = useState('')
  const [selectedStatus, setSelectedStatus] = useState('')
  const [range, setRange] = useState<LogsRange>('24h')
  const [page, setPage] = useState(1)
  const limit = 50

  // Detail view
  const [selectedLog, setSelectedLog] = useState<TrafficLog | null>(null)

  const { data: hostsData } = useProxyHosts({ limit: 100 })
  const hosts: ProxyHost[] = hostsData?.items ?? []
  const { data: stats } = useTrafficStats(includeInternal) as { data: TrafficStats | undefined }

  const {
    data: logsData,
    isPending: isLoading,
    isError: logsFailed,
    isFetching: isRefreshing,
    refetch: refetchLogs,
  } = useTrafficLogs({
    page,
    limit,
    proxyHostId: selectedHost || undefined,
    statusClass: selectedStatus || undefined,
    search: debouncedSearch || undefined,
    range,
    includeInternal,
  })
  const logs: TrafficLog[] = logsData?.items ?? []
  const totalPages = Math.max(1, Math.ceil((logsData?.total ?? 0) / limit))

  const refreshAll = () => {
    queryClient.invalidateQueries({ queryKey: trafficKeys.all })
    queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })
  }

  const handleRefresh = () => {
    refreshAll()
  }

  const handlePurgeLogs = async () => {
    if (!(await confirm({ description: 'Are you sure you want to purge ALL traffic logs? This cannot be undone.', variant: 'destructive' }))) return
    try {
      await api.delete('/api/traffic')
      refreshAll()
      toastSuccess('Traffic logs purged')
    } catch (error) {
      toastError('Failed to purge traffic logs')
    }
  }

  const handleDeleteLog = async (logId: string) => {
    try {
      await api.delete(`/api/traffic/${logId}`)
      queryClient.invalidateQueries({ queryKey: trafficKeys.all })
      toastSuccess('Log entry deleted')
    } catch (error) {
      toastError('Failed to delete log')
    }
  }

  const getStatusColor = (status: number) => {
    if (status >= 500) return 'text-red-600 dark:text-red-400 bg-red-500/10'
    if (status >= 400) return 'text-yellow-700 dark:text-yellow-400 bg-yellow-500/10'
    if (status >= 300) return 'text-blue-600 dark:text-blue-400 bg-blue-500/10'
    return 'text-green-600 dark:text-green-400 bg-green-500/10'
  }

  const formatTime = (ms: number) => {
    if (ms < 1000) return `${ms}ms`
    return `${(ms / 1000).toFixed(2)}s`
  }

  const formatDataBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  if (isLoading) {
    return <ContentSkeleton stats={4} rows={6} />
  }

  if (logsFailed && !logsData) {
    return <LoadError what="traffic logs" onRetry={() => refetchLogs()} />
  }

  return (
    <div className="space-y-4 sm:space-y-6">
      {/* Stats Cards */}
      {stats && (
        <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
          <StatCard title="Today" value={stats.requests_today.toLocaleString()} />
          <StatCard title="This Week" value={stats.requests_this_week.toLocaleString()} />
          <StatCard
            title="Data Transferred"
            value={formatDataBytes(stats.total_bytes_sent + stats.total_bytes_received)}
          />
          <StatCard title="Avg Response" value={formatTime(stats.avg_response_time)} />
        </div>
      )}

      {/* Filters & Actions */}
      <div className="flex flex-col sm:flex-row gap-3 sm:gap-4">
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <Search className="h-4 w-4 text-muted-foreground shrink-0" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => {
              setSearchQuery(e.target.value)
              // A new term changes the result set; page 2 of the old one is meaningless.
              setPage(1)
            }}
            className="flex-1 px-3 sm:px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary text-sm"
            placeholder="Search URI or IP..."
          />
        </div>
        <div className="flex gap-2 flex-wrap">
          <select
            value={selectedHost}
            onChange={(e) => { setSelectedHost(e.target.value); setPage(1) }}
            className="px-3 py-2 rounded-lg border border-input bg-background text-sm min-w-[120px]"
          >
            <option value="">All Hosts</option>
            {hosts.map((host) => (
              <option key={host.id} value={host.id}>{host.domain_names[0]}</option>
            ))}
          </select>
          <Select value={range} onValueChange={(v) => { setRange(v as LogsRange); setPage(1) }}>
            <SelectTrigger aria-label="Time range" className="w-28">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {LOGS_RANGES.map((r) => (
                <SelectItem key={r} value={r}>Last {r}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <select
            value={selectedStatus}
            onChange={(e) => { setSelectedStatus(e.target.value); setPage(1) }}
            className="px-3 py-2 rounded-lg border border-input bg-background text-sm"
          >
            <option value="">All Status</option>
            <option value="200">2xx</option>
            <option value="300">3xx</option>
            <option value="400">4xx</option>
            <option value="500">5xx</option>
          </select>
          <Button variant="outline" size="sm" onClick={handleRefresh} disabled={isRefreshing}>
            <RefreshCw className={`h-4 w-4 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span className="ml-1.5 hidden sm:inline">Refresh</span>
          </Button>
          <Button variant="destructive" size="sm" onClick={handlePurgeLogs}>
            <Trash2 className="h-4 w-4" />
            <span className="ml-1.5 hidden sm:inline">Purge</span>
          </Button>
        </div>
      </div>

      {/* Logs Table */}
      <div className="rounded-xl border border-border bg-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-border bg-muted/30">
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Time</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Host</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Method</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">URI</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Status</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden lg:table-cell">Client IP</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden sm:table-cell">Time</th>
                <th className="px-2 sm:px-4 py-2 sm:py-3 w-10"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 sm:py-12 text-center text-muted-foreground">
                    <Activity className="mx-auto h-10 w-10 sm:h-12 sm:w-12 mb-3 sm:mb-4 opacity-50" />
                    <p>No traffic logs found</p>
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-muted/50 cursor-pointer" onClick={() => setSelectedLog(log)}>
                    <td className="px-2 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm">
                      <div className="flex items-center gap-1 text-muted-foreground">
                        <Clock className="h-3 w-3 hidden sm:block" />
                        <span className="whitespace-nowrap">{new Date(log.timestamp).toLocaleTimeString()}</span>
                      </div>
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm hidden md:table-cell">
                      <div className="flex items-center gap-1">
                        <Globe className="h-3 w-3 text-muted-foreground" />
                        <span className="font-medium truncate max-w-[120px]">{log.host_name || '-'}</span>
                      </div>
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3">
                      <span className={`inline-flex px-1.5 sm:px-2 py-0.5 rounded text-xs font-medium ${
                        log.request_method === 'GET' ? 'bg-green-500/10 text-green-600 dark:text-green-400' :
                        log.request_method === 'POST' ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400' :
                        log.request_method === 'PUT' ? 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400' :
                        log.request_method === 'DELETE' ? 'bg-red-500/10 text-red-600 dark:text-red-400' :
                        'bg-gray-500/10 text-gray-500'
                      }`}>
                        {log.request_method}
                      </span>
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm">
                      <code className="text-xs truncate block max-w-[100px] sm:max-w-[200px] lg:max-w-[300px]">{log.request_uri}</code>
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3">
                      <span className={`inline-flex px-1.5 sm:px-2 py-0.5 rounded text-xs font-medium ${getStatusColor(log.status)}`}>
                        {log.status}
                      </span>
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm font-mono hidden lg:table-cell">
                      <IpAddress
                        ip={log.client_ip}
                        countryCode={log.country_code}
                        countryName={log.country_name}
                        isInternal={log.is_internal}
                      />
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm text-muted-foreground hidden sm:table-cell">
                      {log.response_time ? formatTime(log.response_time) : '-'}
                    </td>
                    <td className="px-2 sm:px-4 py-2 sm:py-3">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={(e) => { e.stopPropagation(); handleDeleteLog(log.id) }}
                        className="text-red-600 hover:text-red-600 dark:text-red-400"
                        title="Delete"
                        aria-label="Delete log entry"
                      >
                        <Trash2 />
                      </Button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {totalPages > 1 && (
          <div className="flex items-center justify-between border-t border-border px-3 sm:px-4 py-2 sm:py-3">
            <p className="text-xs sm:text-sm text-muted-foreground">Page {page} of {totalPages}</p>
            <div className="flex flex-wrap gap-1 sm:gap-2">
              <Button variant="ghost" size="icon-sm" onClick={() => setPage(page - 1)} disabled={page === 1} aria-label="Previous page">
                <ChevronLeft />
              </Button>
              <Button variant="ghost" size="icon-sm" onClick={() => setPage(page + 1)} disabled={page === totalPages} aria-label="Next page">
                <ChevronRight />
              </Button>
            </div>
          </div>
        )}
      </div>

      {/* Log Detail Modal */}
      <Modal
        open={selectedLog !== null}
        onOpenChange={(open) => { if (!open) setSelectedLog(null) }}
        size="2xl"
        srTitle="Analytics — Request details"
      >
        {selectedLog && (
          <ModalBody className="p-0">
            <div className="border-b border-border p-4 sm:p-6">
              <div className="flex items-center justify-between">
                <h2 className="text-lg sm:text-xl font-semibold flex items-center gap-2">
                  <FileText className="h-5 w-5" />
                  Request Details
                </h2>
              </div>
            </div>
            <div className="p-4 sm:p-6 space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:gap-4">
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Timestamp</p>
                  <p className="font-medium text-sm sm:text-base">{new Date(selectedLog.timestamp).toLocaleString()}</p>
                </div>
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Client IP</p>
                  <div className="flex items-center gap-2">
                    <IpAddress
                      ip={selectedLog.client_ip}
                      countryCode={selectedLog.country_code}
                      countryName={selectedLog.country_name}
                      isInternal={selectedLog.is_internal}
                    />
                  </div>
                </div>
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Method</p>
                  <span className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${
                    selectedLog.request_method === 'GET' ? 'bg-green-500/10 text-green-600 dark:text-green-400' :
                    selectedLog.request_method === 'POST' ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400' :
                    'bg-gray-500/10 text-gray-500'
                  }`}>
                    {selectedLog.request_method}
                  </span>
                </div>
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Status</p>
                  <span className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${getStatusColor(selectedLog.status)}`}>
                    {selectedLog.status}
                  </span>
                </div>
              </div>
              <div>
                <p className="text-xs sm:text-sm text-muted-foreground mb-1">URI</p>
                <code className="block p-2 sm:p-3 rounded-lg bg-muted text-xs sm:text-sm break-all">{selectedLog.request_uri}</code>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 sm:gap-4">
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Response Time</p>
                  <p className="font-medium text-sm">{selectedLog.response_time ? formatTime(selectedLog.response_time) : '-'}</p>
                </div>
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Bytes Sent</p>
                  <p className="font-medium text-sm">{selectedLog.bytes_sent ? formatDataBytes(selectedLog.bytes_sent) : '-'}</p>
                </div>
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground">Bytes Received</p>
                  <p className="font-medium text-sm">{selectedLog.bytes_received ? formatDataBytes(selectedLog.bytes_received) : '-'}</p>
                </div>
              </div>
              {selectedLog.user_agent && (
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground mb-1">User Agent</p>
                  <code className="block p-2 sm:p-3 rounded-lg bg-muted text-xs break-all">{selectedLog.user_agent}</code>
                </div>
              )}
              {selectedLog.referer && (
                <div>
                  <p className="text-xs sm:text-sm text-muted-foreground mb-1">Referer</p>
                  <code className="block p-2 sm:p-3 rounded-lg bg-muted text-xs break-all">{selectedLog.referer}</code>
                </div>
              )}
            </div>
            <div className="border-t border-border p-3 sm:p-4 flex justify-end">
              <Button variant="outline" onClick={() => setSelectedLog(null)}>Close</Button>
            </div>
          </ModalBody>
        )}
      </Modal>
    </div>
  )
}
