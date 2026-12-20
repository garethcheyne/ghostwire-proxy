'use client'

import { Ban, KeyRound, ShieldX } from 'lucide-react'
import { IpAddress } from '@/components/ip-address'
import { StatCard } from '@/components/stat-card'
import { useAuthErrors } from '@/lib/queries/dashboard'
import type { SecurityPeriod } from '@/lib/queries/security'

/**
 * Refused (403) and unauthenticated (401) requests and failed sign-ins, admin and auth walls.
 * Moved here from the home dashboard; shows nothing when there were none.
 */
export function AuthFailures({ period, includeInternal = false }: { period: SecurityPeriod; includeInternal?: boolean }) {
  const { data: authErrors } = useAuthErrors(period, includeInternal)
  const periodLabel = period === '24h' ? 'Last 24 hours' : period === '7d' ? 'Last 7 days' : 'Last 30 days'
  return (
    <>
    {authErrors && (authErrors.summary.total_403 > 0 || authErrors.summary.total_401 > 0 || authErrors.summary.failed_logins > 0) && (
      <>
        {/* Auth Error Summary */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 sm:gap-4 md:gap-6">
          <StatCard title="403" value={authErrors.summary.total_403} icon={ShieldX} tone="warning" description={periodLabel} />
          <StatCard title="401" value={authErrors.summary.total_401} icon={Ban} tone="warning" description={periodLabel} />
          <StatCard title="Failed" value={authErrors.summary.failed_logins} icon={KeyRound} tone="danger" description={periodLabel} />
        </div>

        <div className="grid grid-cols-1 gap-4 sm:gap-6 lg:grid-cols-2">
          {/* Recent 403/401 Events */}
          <div className="rounded-xl border border-border bg-card">
            <div className="border-b border-border p-4 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldX className="h-4 w-4 text-muted-foreground" />
                <h2 className="font-semibold">Recent 403/401 Events</h2>
              </div>
              <a href="/dashboard/analytics" className="text-xs text-brand hover:underline">Analytics →</a>
            </div>
            <div className="p-4 max-h-80 overflow-y-auto">
              {authErrors.recent_events.length === 0 ? (
                <p className="text-center text-muted-foreground py-4">No events in this period</p>
              ) : (
                <div className="space-y-2">
                  {authErrors.recent_events.slice(0, 15).map((evt, idx) => (
                    <div key={idx} className="flex items-start gap-3 rounded-lg border border-border p-2.5 text-sm">
                      <span className={`shrink-0 text-xs font-mono font-bold px-1.5 py-0.5 rounded ${
                        evt.status === 403 ? 'bg-orange-500/10 text-orange-700 dark:text-orange-400' : 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400'
                      }`}>
                        {evt.status}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2 flex-wrap">
                          <IpAddress ip={evt.ip} />
                          <span className="text-xs text-muted-foreground">→</span>
                          <span className="text-xs font-medium truncate">{evt.host}</span>
                        </div>
                        <code className="text-xs text-muted-foreground block truncate mt-0.5">
                          {evt.method} {evt.uri}
                        </code>
                      </div>
                      <span className="text-xs text-muted-foreground whitespace-nowrap shrink-0">
                        {new Date(evt.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Top Offenders & Failed Logins */}
          <div className="space-y-6">
            {/* Top Offenders */}
            <div className="rounded-xl border border-border bg-card">
              <div className="border-b border-border p-4">
                <h2 className="font-semibold">Top Offenders (403/401)</h2>
              </div>
              <div className="p-4">
                {authErrors.top_offenders.length === 0 ? (
                  <p className="text-center text-muted-foreground py-4">No offenders</p>
                ) : (
                  <div className="space-y-2">
                    {authErrors.top_offenders.map((ip) => {
                      const max = authErrors.top_offenders[0]?.count || 1
                      const pct = (ip.count / max) * 100
                      return (
                        <div key={ip.ip}>
                          <div className="flex items-center justify-between text-sm mb-1">
                            <IpAddress ip={ip.ip} />
                            <span className="text-xs text-muted-foreground">{ip.count} hits</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-muted overflow-hidden">
                            <div className="h-full rounded-full bg-orange-500" style={{ width: `${pct}%` }} />
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            </div>

            {/* Failed Logins */}
            {authErrors.failed_logins.length > 0 && (
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border p-4 flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-muted-foreground" />
                  <h2 className="font-semibold">Failed Login Attempts</h2>
                </div>
                <div className="p-4">
                  <div className="space-y-2">
                    {authErrors.failed_logins.slice(0, 8).map((login, idx) => (
                      <div key={idx} className="flex items-center justify-between rounded-lg border border-border p-2.5 text-sm">
                        <div className="flex items-center gap-3 min-w-0">
                          <span className={`text-[11px] sm:text-xs px-1.5 py-0.5 rounded-full ${
                            login.type === 'admin' ? 'bg-red-500/10 text-red-600 dark:text-red-400' : 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400'
                          }`}>
                            {login.type}
                          </span>
                          <div className="min-w-0">
                            <span className="text-xs font-medium">{login.email || 'Unknown'}</span>
                            <span className="text-xs text-muted-foreground ml-2 inline-flex items-center gap-1">from <IpAddress ip={login.ip || '?'} /></span>
                          </div>
                        </div>
                        <span className="text-xs text-muted-foreground whitespace-nowrap">
                          {new Date(login.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </>
    )}
    </>
  )
}
