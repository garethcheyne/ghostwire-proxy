'use client'

import { useMemo, useState } from 'react'
import {
  Globe,
  Shield,
  Activity,
  AlertTriangle,
  CheckCircle,
  Server,
} from 'lucide-react'
import { formatBytes } from '@/lib/utils'
import { useProxyHosts } from '@/lib/queries/proxy-hosts'
import {
  useCertificates,
  useTrafficStats,
} from '@/lib/queries/dashboard'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { SecuritySummary } from '@/components/security/security-summary'
import { LayoutDashboard as HeaderIcon } from 'lucide-react'

export default function DashboardPage() {
  // Each query is independent — React Query handles caching, dedupe, retries,
  // and stale-while-revalidate so slow endpoints never block fast ones.
  // Counts come from X-Total-Count, so only the rows the cards show are fetched: the 5 hosts in
  // the list, and one row (for its total) of the enabled hosts.
  const hostsQuery = useProxyHosts({ limit: 5 })
  const activeHostsQuery = useProxyHosts({ limit: 1, enabled: true })
  // Valid/expiring are counted from the rows, so this takes the API's largest page (100).
  const certsQuery = useCertificates({ limit: 100 })
  const trafficQuery = useTrafficStats()

  // Memoised so a pending query doesn't hand useMemo below a new [] on every render.
  const hosts = useMemo(() => hostsQuery.data?.items ?? [], [hostsQuery.data])
  const certificates = useMemo(() => certsQuery.data?.items ?? [], [certsQuery.data])
  const trafficStats = trafficQuery.data ?? null

  // Read the clock once per mount: rendering must not call Date.now() (React purity rule).
  const [now] = useState(Date.now)

  const hostsTotal = hostsQuery.data?.total ?? 0
  const certsTotal = certsQuery.data?.total ?? 0
  const activeHosts = activeHostsQuery.data?.total ?? hosts.filter((h) => h.enabled).length

  const { validCerts, expiringCerts } = useMemo(() => {
    const valid = certificates.filter((c) => c.status === 'valid').length
    const expiring = certificates.filter((c) => {
      if (!c.expires_at) return false
      const days = Math.floor(
        (new Date(c.expires_at).getTime() - now) / (1000 * 60 * 60 * 24)
      )
      return days <= 30 && days > 0
    }).length
    return { validCerts: valid, expiringCerts: expiring }
  }, [certificates, now])

  // Only show the full-page spinner while *all three* core queries are pending.
  // Once any one resolves we render the page so cards fill in progressively.
  const isLoading = hostsQuery.isPending && certsQuery.isPending && trafficQuery.isPending

  const loadFailed = hostsQuery.isError && certsQuery.isError && trafficQuery.isError
  const retry = () => {
    hostsQuery.refetch()
    activeHostsQuery.refetch()
    certsQuery.refetch()
    trafficQuery.refetch()
  }

  const header = (
    <PageHeader
      icon={HeaderIcon}
      title="Dashboard"
      description="Your sites, certificates and traffic, and the last 24 hours of attacks (details under Security)."
    />
  )

  if (isLoading || loadFailed) {
    return (
      <div className="space-y-4 sm:space-y-6">
        {header}
        {loadFailed ? <LoadError what="the dashboard" onRetry={retry} /> : <ContentSkeleton stats={4} rows={4} />}
      </div>
    )
  }

  return (
    <div className="space-y-4 sm:space-y-6">
      {header}

      {/* Stats Grid */}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 md:gap-6 lg:grid-cols-4">
        <StatCard
          title="Proxy Hosts"
          value={hostsTotal}
          icon={Globe}
          description={`${activeHosts} active`}
        />
        <StatCard
          title="SSL Certificates"
          value={certsTotal}
          icon={Shield}
          description={
            expiringCerts > 0
              ? `${expiringCerts} expiring soon`
              : `${validCerts} valid`
          }
        />
        <StatCard
          title="Requests Today"
          value={trafficStats?.requests_today.toLocaleString() || '0'}
          icon={Activity}
        />
        <StatCard
          title="Total Traffic"
          value={formatBytes(
            (trafficStats?.total_bytes_sent || 0) +
              (trafficStats?.total_bytes_received || 0)
          )}
          icon={Server}
        />
      </div>

      <SecuritySummary />

      {/* Recent Activity */}
      <div className="grid grid-cols-1 gap-4 sm:gap-6 lg:grid-cols-2">
        {/* Active Hosts */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border p-3 sm:p-4">
            <h2 className="text-sm sm:text-base font-semibold">Active Proxy Hosts</h2>
          </div>
          <div className="p-3 sm:p-4">
            {hosts.length === 0 ? (
              <p className="text-center text-muted-foreground py-6 sm:py-8 text-sm">
                No proxy hosts configured
              </p>
            ) : (
              <div className="space-y-2 sm:space-y-3">
                {hosts.slice(0, 5).map((host) => (
                  <div
                    key={host.id}
                    className="flex items-center justify-between rounded-lg border border-border p-2.5 sm:p-3"
                  >
                    <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
                      <div
                        className={`h-2 w-2 rounded-full shrink-0 ${
                          host.enabled ? 'bg-green-500' : 'bg-gray-400'
                        }`}
                      />
                      <div className="min-w-0 flex-1">
                        <p className="font-medium text-sm sm:text-base truncate" data-private="domain">{host.domain_names[0]}</p>
                        <p className="text-xs sm:text-sm text-muted-foreground truncate" data-private="address">
                          → {host.forward_host}:{host.forward_port}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 shrink-0 ml-2">
                      {host.ssl_enabled && (
                        <Shield className="h-4 w-4 text-green-600 dark:text-green-400" />
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Certificates Status */}
        <div className="rounded-xl border border-border bg-card">
          <div className="border-b border-border p-3 sm:p-4">
            <h2 className="text-sm sm:text-base font-semibold">SSL Certificates</h2>
          </div>
          <div className="p-3 sm:p-4">
            {certificates.length === 0 ? (
              <p className="text-center text-muted-foreground py-6 sm:py-8 text-sm">
                No certificates configured
              </p>
            ) : (
              <div className="space-y-2 sm:space-y-3">
                {certificates.slice(0, 5).map((cert) => {
                  const daysUntilExpiry = cert.expires_at
                    ? Math.floor(
                        (new Date(cert.expires_at).getTime() - now) /
                          (1000 * 60 * 60 * 24)
                      )
                    : null

                  return (
                    <div
                      key={cert.id}
                      className="flex items-center justify-between rounded-lg border border-border p-2.5 sm:p-3 gap-2"
                    >
                      <div className="flex items-center gap-2 sm:gap-3 min-w-0 flex-1">
                        {cert.status === 'valid' ? (
                          <CheckCircle className="h-4 w-4 sm:h-5 sm:w-5 text-green-600 dark:text-green-400 shrink-0" />
                        ) : cert.status === 'error' ? (
                          <AlertTriangle className="h-4 w-4 sm:h-5 sm:w-5 text-red-600 dark:text-red-400 shrink-0" />
                        ) : (
                          <AlertTriangle className="h-4 w-4 sm:h-5 sm:w-5 text-yellow-700 dark:text-yellow-400 shrink-0" />
                        )}
                        <div className="min-w-0 flex-1">
                          <p className="font-medium text-sm sm:text-base truncate" data-private="domain">{cert.name}</p>
                          <p className="text-xs sm:text-sm text-muted-foreground truncate" data-private="domain">
                            {cert.domain_names.slice(0, 2).join(', ')}
                            {cert.domain_names.length > 2 &&
                              ` +${cert.domain_names.length - 2} more`}
                          </p>
                        </div>
                      </div>
                      {daysUntilExpiry !== null && (
                        <span
                          className={`text-xs sm:text-sm shrink-0 ${
                            daysUntilExpiry <= 7
                              ? 'text-red-600 dark:text-red-400'
                              : daysUntilExpiry <= 30
                              ? 'text-yellow-700 dark:text-yellow-400'
                              : 'text-muted-foreground'
                          }`}
                        >
                          {daysUntilExpiry}d
                        </span>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
      </div>

    </div>
  )
}
