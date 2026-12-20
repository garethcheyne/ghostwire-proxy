'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useQueryClient } from '@tanstack/react-query'
import { Radar, RefreshCw, ShieldAlert, ShieldBan, ShieldCheck, Swords, Bot } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { chartTooltip } from '@/lib/chart-style'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { Button } from '@/components/ui/button'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { SecurityTab } from '@/components/analytics/security-tab'
import { AuthFailures } from '@/components/security/auth-failures'
import { useIncludeInternal } from '@/lib/use-include-internal'
import { formatDateTime } from '@/lib/utils'
import { securityKeys } from '@/lib/queries/keys'
import {
  OUTCOMES,
  useSecurityOverview,
  type SecurityOverview,
  type SecurityPeriod,
} from '@/lib/queries/security'
import { IncidentList } from '@/components/security/incident-list'
import { Defences } from '@/components/security/defence-layers'
import { RankedList } from '@/components/security/ranked-list'

const PERIODS: SecurityPeriod[] = ['24h', '7d', '30d']

export default function SecurityPage() {
  const [period, setPeriod] = useState<SecurityPeriod>('24h')
  const [view, setView] = useState<'attacks' | 'trends'>('attacks')
  const [includeInternal] = useIncludeInternal()
  const queryClient = useQueryClient()
  const overview = useSecurityOverview(period)
  const [refreshing, setRefreshing] = useState(false)

  const refresh = async () => {
    setRefreshing(true)
    await queryClient.invalidateQueries({ queryKey: securityKeys.all })
    setRefreshing(false)
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Radar}
        title="Security"
        description="Attacks on your sites, what each one got, and how every defence responded."
        actions={
          <>
            <Tabs value={period} onValueChange={(v) => setPeriod(v as SecurityPeriod)}>
              <TabsList aria-label="Period">
                {PERIODS.map((p) => (
                  <TabsTrigger key={p} value={p} className="px-2.5 py-1">
                    {p}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
            <Button variant="outline" size="lg" onClick={refresh} disabled={refreshing}>
              <RefreshCw className={refreshing ? 'animate-spin' : ''} />
              <span className="hidden sm:inline">Refresh</span>
            </Button>
          </>
        }
      />

      <div className="flex w-full gap-1 overflow-x-auto rounded-lg bg-muted p-1 sm:w-fit" role="tablist">
        {(
          [
            ['attacks', 'Attacks'],
            ['trends', 'Trends & history'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            role="tab"
            aria-selected={view === key}
            onClick={() => setView(key)}
            className={`whitespace-nowrap rounded-md px-3 py-2 text-sm font-medium ${
              view === key ? 'bg-background shadow-sm' : 'text-muted-foreground hover:bg-background/50'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {view === 'trends' ? (
        <SecurityTab period={period} includeInternal={includeInternal} />
      ) : overview.isError ? (
        <LoadError what="the security overview" onRetry={() => void overview.refetch()} />
      ) : !overview.data ? (
        <ContentSkeleton stats={4} rows={6} />
      ) : (
        <>
          <Attacks o={overview.data} period={period} />
          <AuthFailures period={period} includeInternal={includeInternal} />
        </>
      )}
    </div>
  )
}

function Attacks({ o, period }: { o: SecurityOverview; period: SecurityPeriod }) {
  const reachedShare = o.attack_requests ? Math.round((o.attack_requests_reached_app / o.attack_requests) * 100) : 0
  return (
    <>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard
          title="Attacks"
          value={o.incidents.toLocaleString()}
          icon={Swords}
          tone={o.incidents ? 'warning' : 'default'}
          description={`from ${o.attacking_ips.toLocaleString()} IPs`}
        />
        <StatCard
          title="Reached your apps"
          value={o.attack_requests_reached_app.toLocaleString()}
          icon={ShieldAlert}
          tone={o.attack_requests_reached_app ? 'danger' : 'success'}
          description={`${reachedShare}% of ${o.attack_requests.toLocaleString()} attack requests`}
        />
        <StatCard
          title="Refused by the proxy"
          value={o.requests_blocked.toLocaleString()}
          icon={ShieldCheck}
          tone="success"
          description={`plus ${o.attack_requests_decoyed.toLocaleString()} answered with decoys`}
        />
        <StatCard
          title="New bans"
          value={o.blocks_new.toLocaleString()}
          icon={ShieldBan}
          description={`${o.firewall_bans_new.toLocaleString()} sent to firewalls`}
        />
      </div>

      <Defences o={o} />
      <IncidentList period={period} />

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border bg-card p-4 sm:p-6">
          <h2 className="mb-4 font-semibold">Threat events</h2>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={o.timeline}>
              <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
              <XAxis
                dataKey="bucket"
                fontSize={11}
                tickFormatter={(v: string) =>
                  period === '24h'
                    ? new Date(v).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
                    : new Date(v).toLocaleDateString([], { day: 'numeric', month: 'short' })
                }
              />
              <YAxis fontSize={11} width={40} />
              <Tooltip {...chartTooltip} labelFormatter={(v) => formatDateTime(String(v))} />
              <Bar dataKey="blocked" name="Blocked" stackId="a" fill={OUTCOMES.blocked.fill} />
              <Bar dataKey="deceived" name="Deceived" stackId="a" fill={OUTCOMES.decoy.fill} />
              <Bar dataKey="logged" name="Logged only" stackId="a" fill={OUTCOMES.other.fill} />
            </BarChart>
          </ResponsiveContainer>
        </section>
        <RankedList
          title="Attack types"
          rows={o.categories.map((c) => ({
            key: c.category,
            label: c.category.replace(/_/g, ' '),
            value: c.events,
            note: `${Math.round((c.blocked / Math.max(c.events, 1)) * 100)}% blocked`,
          }))}
        />
        <RankedList
          title="Networks attacking"
          rows={o.networks.map((n) => ({ key: n.asn, label: n.name ?? n.asn, value: n.events, note: `${n.asn} · ${n.ips} IPs` }))}
        />
        <RankedList
          title="Countries"
          rows={o.countries.map((c) => ({ key: c.code, label: c.name ?? c.code, value: c.events, note: `${c.ips} IPs` }))}
        />
        <RankedList
          title="Most targeted sites"
          rows={o.targets.map((t) => ({ key: t.host, label: t.host, value: t.events, note: `${t.ips} IPs` }))}
        />
        <section className="rounded-xl border bg-card p-4 sm:p-6">
          <h2 className="mb-4 flex items-center gap-2 font-semibold">
            <Bot className="h-4 w-4 text-muted-foreground" /> AI agents and traps
          </h2>
          <dl className="grid grid-cols-2 gap-4 text-sm">
            {(
              [
                ['Agents suspected', o.agents.suspected],
                ['Agents confirmed', o.agents.confirmed],
                ['Honeypot trap hits', o.agents.honeypot_hits],
                ['Honeytokens used', o.agents.honeytokens_used],
              ] as const
            ).map(([label, value]) => (
              <div key={label}>
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="text-xl font-semibold">{value.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-4 flex gap-4 text-sm">
            <Link href="/dashboard/agent-detection" className="text-primary hover:underline">AI Agents →</Link>
            <Link href="/dashboard/threats" className="text-primary hover:underline">Threats & honeypot →</Link>
          </div>
        </section>
      </div>
    </>
  )
}
