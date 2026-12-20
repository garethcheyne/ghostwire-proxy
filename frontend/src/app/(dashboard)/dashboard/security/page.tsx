'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useQueryClient } from '@tanstack/react-query'
import {
  Radar,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Swords,
  Bot,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { IpAddress } from '@/components/ip-address'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Label } from '@/components/ui/label'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { SecurityTab } from '@/components/analytics/security-tab'
import { IncidentSheet } from '@/components/security/incident-sheet'
import { AuthFailures } from '@/components/security/auth-failures'
import { useIncludeInternal } from '@/lib/use-include-internal'
import { formatDateTime } from '@/lib/utils'
import { securityKeys } from '@/lib/queries/keys'
import {
  OUTCOMES,
  formatAfter,
  formatSeconds,
  useIncidents,
  useSecurityOverview,
  type Incident,
  type SecurityOverview,
  type SecurityPeriod,
} from '@/lib/queries/security'

const PERIODS: SecurityPeriod[] = ['24h', '7d', '30d']
const PAGE = 25
const FIREWALL_TYPES: Record<string, string> = {
  unifi: 'UniFi',
  routeros: 'RouterOS',
  pfsense: 'pfSense',
  opnsense: 'OPNsense',
  cloudflare: 'Cloudflare WAF',
}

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
              <Tooltip labelFormatter={(v) => formatDateTime(String(v))} />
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

function Defences({ o }: { o: SecurityOverview }) {
  return (
    <section className="rounded-xl border bg-card">
      <div className="flex items-center justify-between p-4 pb-2 sm:px-6">
        <h2 className="font-semibold">Defence layers</h2>
        <Link href="/dashboard/firewalls" className="text-sm text-primary hover:underline">Firewalls →</Link>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="sm:pl-6">Layer</TableHead>
            <TableHead className="text-right">Banned</TableHead>
            <TableHead className="text-right">Waiting</TableHead>
            <TableHead className="hidden text-right sm:table-cell">Typical delay</TableHead>
            <TableHead className="hidden md:table-cell">State</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow>
            <TableCell className="sm:pl-6">
              <div className="font-medium">Proxy</div>
              <div className="text-xs text-muted-foreground">Ghostwire’s own block list</div>
            </TableCell>
            <TableCell className="text-right">{(o.actors.firewall_banned + o.actors.perm_blocked).toLocaleString()}</TableCell>
            <TableCell className="text-right text-muted-foreground">{o.actors.temp_blocked} temp</TableCell>
            <TableCell className="hidden text-right sm:table-cell">up to 1 min</TableCell>
            <TableCell className="hidden text-sm text-green-600 md:table-cell dark:text-green-400">Active</TableCell>
          </TableRow>
          {o.firewalls.map((f) => (
            <TableRow key={f.id}>
              <TableCell className="sm:pl-6">
                <div className="font-medium">{f.name}</div>
                <div className="text-xs text-muted-foreground">{FIREWALL_TYPES[f.type] ?? f.type}</div>
              </TableCell>
              <TableCell className="text-right">{f.pushed.toLocaleString()}</TableCell>
              <TableCell className={`text-right ${f.failing ? 'text-red-600 dark:text-red-400' : f.pending ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground'}`}>
                {f.pending}
                {f.failing > 0 && ` (${f.failing} failing)`}
              </TableCell>
              <TableCell className="hidden text-right sm:table-cell">
                {f.median_push_seconds !== null ? formatSeconds(f.median_push_seconds) : '—'}
              </TableCell>
              <TableCell className="hidden max-w-[18rem] text-sm md:table-cell">
                {!f.enabled ? (
                  <span className="text-muted-foreground">Turned off</span>
                ) : f.last_error ? (
                  <span className="block truncate text-red-600 dark:text-red-400" title={f.last_error}>{f.last_error}</span>
                ) : (
                  <span className="text-green-600 dark:text-green-400">
                    Active{f.last_sync_at && <span className="text-muted-foreground"> · last ban {formatDateTime(f.last_sync_at)}</span>}
                  </span>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </section>
  )
}

function IncidentList({ period }: { period: SecurityPeriod }) {
  const [significant, setSignificant] = useState(true)
  const [page, setPage] = useState(0)
  const [open, setOpen] = useState<Incident | null>(null)
  const query = useIncidents({ period, significant, skip: page * PAGE, limit: PAGE })
  const data = query.data
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE)) : 1

  return (
    <section className="rounded-xl border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-3 p-4 pb-2 sm:px-6">
        <div>
          <h2 className="font-semibold">Attacks</h2>
          <p className="text-sm text-muted-foreground">
            One row per burst from one IP. Select a row to see its timeline.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Switch
            id="minor"
            checked={!significant}
            onCheckedChange={(v) => {
              setSignificant(!v)
              setPage(0)
            }}
          />
          <Label htmlFor="minor" className="text-sm font-normal">
            Include minor ({data ? data.all_total - (significant ? data.total : 0) : '…'})
          </Label>
        </div>
      </div>
      {query.isError ? (
        <LoadError what="the attack list" onRetry={() => void query.refetch()} className="m-4" />
      ) : !data ? (
        <ContentSkeleton rows={6} className="p-4" />
      ) : data.items.length === 0 ? (
        <p className="p-6 text-sm text-muted-foreground">No attacks in this period.</p>
      ) : (
        <>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="sm:pl-6">When</TableHead>
                <TableHead>Attacker</TableHead>
                <TableHead className="hidden lg:table-cell">Went for</TableHead>
                <TableHead>What it got</TableHead>
                <TableHead className="hidden md:table-cell">Defences</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((i) => (
                <TableRow
                  key={`${i.ip}:${i.started}`}
                  className="cursor-pointer"
                  onClick={() => setOpen(i)}
                  tabIndex={0}
                  onKeyDown={(e) => e.key === 'Enter' && setOpen(i)}
                >
                  <TableCell className="align-top sm:pl-6">
                    <div className="whitespace-nowrap text-sm">{formatDateTime(i.started)}</div>
                    <div className="text-xs text-muted-foreground">
                      {formatAfter(i.started, i.ended)} · <span className={`rounded border px-1 severity-${i.severity}`}>{i.severity}</span>
                    </div>
                  </TableCell>
                  <TableCell className="align-top">
                    <div onClick={(e) => e.stopPropagation()}>
                      <IpAddress ip={i.ip} countryCode={i.country_code ?? undefined} countryName={i.country_name ?? undefined} />
                    </div>
                    <div className="max-w-[14rem] truncate text-xs text-muted-foreground" title={i.as_name ?? ''}>
                      {i.as_name ?? 'Unknown network'}
                    </div>
                  </TableCell>
                  <TableCell className="hidden max-w-[16rem] align-top lg:table-cell">
                    <div className="truncate text-sm">{i.categories.map((c) => c.replace(/_/g, ' ')).join(', ')}</div>
                    <div className="truncate text-xs text-muted-foreground">{i.hosts.join(', ')}</div>
                  </TableCell>
                  <TableCell className="align-top">
                    <OutcomeBar i={i} />
                  </TableCell>
                  <TableCell className="hidden align-top text-xs md:table-cell">
                    <DefenceTimes i={i} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <div className="flex items-center justify-between p-4 text-sm text-muted-foreground sm:px-6">
            <span>
              {data.total.toLocaleString()} attacks · page {page + 1} of {pages}
            </span>
            <div className="flex gap-2">
              <Button variant="outline" size="sm" disabled={page === 0} onClick={() => setPage(page - 1)}>
                <ChevronLeft /> Newer
              </Button>
              <Button variant="outline" size="sm" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>
                Older <ChevronRight />
              </Button>
            </div>
          </div>
        </>
      )}
      <IncidentSheet incident={open} onClose={() => setOpen(null)} />
    </section>
  )
}

function OutcomeBar({ i }: { i: Incident }) {
  const parts = (['reached_app', 'decoy', 'blocked', 'other'] as const).filter((k) => i[k] > 0)
  return (
    <div className="min-w-[9rem] space-y-1">
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
        {parts.map((k) => (
          <div key={k} style={{ width: `${(i[k] / Math.max(i.requests, 1)) * 100}%`, background: OUTCOMES[k].fill }} />
        ))}
      </div>
      <div className="text-xs">
        {i.requests === 0 ? (
          <span className="text-muted-foreground">no requests logged</span>
        ) : (
          <>
            <span className={i.reached_app ? OUTCOMES.reached_app.text : 'text-muted-foreground'}>
              {i.reached_app} of {i.requests} reached apps
            </span>
            {i.blocked > 0 && <span className="text-muted-foreground"> · {i.blocked} blocked</span>}
          </>
        )}
      </div>
    </div>
  )
}

function DefenceTimes({ i }: { i: Incident }) {
  const rows: [string, string | null, string?][] = [
    ['Proxy', formatAfter(i.started, i.first_blocked_at ?? i.block_decided_at)],
    ...i.firewalls.map(
      (f) => [f.firewall, f.status === 'pushed' ? formatAfter(i.started, f.pushed_at) : null, f.status] as [string, string | null, string]
    ),
  ]
  if (!i.block_decided_at && !i.firewalls.length) return <span className="text-muted-foreground">Not blocked ({i.status?.replace(/_/g, ' ') ?? 'not tracked'})</span>
  return (
    <ul className="space-y-0.5">
      {rows.map(([name, after, status]) => (
        <li key={name} className="whitespace-nowrap">
          {name}:{' '}
          {after ? (
            <span className="text-foreground">+{after}</span>
          ) : (
            <span className="text-amber-700 dark:text-amber-400">{status === 'pending' ? 'pending' : '—'}</span>
          )}
        </li>
      ))}
    </ul>
  )
}

function RankedList({ title, rows }: { title: string; rows: { key: string; label: string; value: number; note?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <section className="rounded-xl border bg-card p-4 sm:p-6">
      <h2 className="mb-4 font-semibold">{title}</h2>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nothing in this period.</p>
      ) : (
        <ul className="space-y-2.5">
          {rows.map((r) => (
            <li key={r.key} className="space-y-1 text-sm">
              <div className="flex justify-between gap-3">
                <span className="truncate" title={r.label}>{r.label}</span>
                <span className="shrink-0 text-muted-foreground">
                  {r.value.toLocaleString()}
                  {r.note && <span className="hidden sm:inline"> · {r.note}</span>}
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-muted">
                <div className="h-1.5 rounded-full bg-primary/60" style={{ width: `${(r.value / max) * 100}%` }} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
