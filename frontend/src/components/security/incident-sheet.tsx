'use client'

import Link from 'next/link'
import { Ban, ShieldAlert } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { chartTooltip } from '@/lib/chart-style'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Skeleton } from '@/components/ui/skeleton'
import { LoadError } from '@/components/load-state'
import { IpAddress } from '@/components/ip-address'
import { formatDateTime } from '@/lib/utils'
import {
  OUTCOMES,
  formatOffset,
  formatRange,
  useIncidentDetail,
  type Incident,
  type IncidentDetail,
  type Outcome,
} from '@/lib/queries/security'

const ORDER: Outcome[] = ['reached_app', 'decoy', 'blocked', 'other']

/** One attack: what it asked for, what it got, and when each defence acted. */
export function IncidentSheet({ incident, onClose }: { incident: Incident | null; onClose: () => void }) {
  const query = useIncidentDetail(incident)
  const d = query.data

  return (
    <Sheet open={incident !== null} onOpenChange={(open) => !open && onClose()}>
      <SheetContent
        side="right"
        className="gap-0 overflow-y-auto bg-background data-[side=right]:w-full data-[side=right]:sm:max-w-3xl"
      >
        <div className="sticky top-0 z-10 border-b bg-background py-3 pl-4 pr-12">
          <SheetTitle className="flex flex-wrap items-center gap-2 font-semibold">
            <ShieldAlert className="h-4 w-4 shrink-0 text-muted-foreground" />
            <span>Attack from</span>
            {incident && <IpAddress ip={incident.ip} countryCode={incident.country_code ?? undefined} />}
          </SheetTitle>
          <SheetDescription>
            {incident && `${formatRange(incident.started, incident.ended)} · ${incident.events} threat events`}
          </SheetDescription>
        </div>

        <div className="space-y-6 p-4">
          {query.isError ? (
            <LoadError what="this attack" onRetry={() => void query.refetch()} />
          ) : !d || !incident ? (
            <div className="space-y-4" aria-busy="true">
              <Skeleton className="h-24 rounded-xl" />
              <Skeleton className="h-48 rounded-xl" />
              <Skeleton className="h-64 rounded-xl" />
            </div>
          ) : (
            <Detail d={d} incident={incident} />
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}

function Detail({ d, incident }: { d: IncidentDetail; incident: Incident }) {
  const total = ORDER.reduce((n, o) => n + d.totals[o], 0)
  const chart = Object.values(
    d.series.reduce<Record<string, Record<string, number | string>>>((acc, r) => {
      const row = (acc[r.bucket] ??= { bucket: r.bucket })
      row[r.outcome] = r.requests
      return acc
    }, {})
  )
  const steps: { label: string; at: string | null; note?: string }[] = [
    { label: 'First threat event', at: incident.started },
    { label: 'Ghostwire decided to block it', at: d.block_decided_at },
    { label: 'The proxy first refused a request', at: d.first_blocked_at },
    { label: 'Firewall ban queued', at: d.firewall_banned_at },
    ...d.firewalls.map((f) => ({
      label: `On ${f.firewall}`,
      at: f.status === 'pushed' ? f.pushed_at : null,
      note: f.status === 'pushed' ? undefined : 'still pending',
    })),
    { label: 'Last threat event', at: incident.ended },
  ]

  return (
    <>
      <section className="space-y-3">
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {ORDER.map((o) => (
            <div key={o} className="rounded-lg border bg-card p-3">
              <div className="text-xs text-muted-foreground">{OUTCOMES[o].label}</div>
              <div className={`text-xl font-semibold ${d.totals[o] ? OUTCOMES[o].text : ''}`}>{d.totals[o]}</div>
            </div>
          ))}
        </div>
        {d.reached_app_after_block_decided > 0 && (
          <p className="text-sm text-red-600 dark:text-red-400">
            {d.reached_app_after_block_decided} of {total} requests reached your apps after Ghostwire had decided to
            block this IP: the proxy reloads its block list once a minute.
          </p>
        )}
      </section>

      <section className="rounded-xl border bg-card p-4">
        <h3 className="mb-3 font-semibold">Requests every {d.bucket_seconds < 60 ? `${d.bucket_seconds} s` : `${d.bucket_seconds / 60} min`}</h3>
        <ResponsiveContainer width="100%" height={180}>
          <BarChart data={chart}>
            <CartesianGrid strokeDasharray="3 3" className="stroke-border" vertical={false} />
            <XAxis
              dataKey="bucket"
              tickFormatter={(v: string) => new Date(v).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: d.bucket_seconds < 60 ? '2-digit' : undefined })}
              fontSize={11}
              minTickGap={24}
              interval="preserveStartEnd"
            />
            <YAxis allowDecimals={false} fontSize={11} width={32} />
            <Tooltip {...chartTooltip} labelFormatter={(v) => formatDateTime(String(v))} />
            {ORDER.map((o) => (
              <Bar key={o} dataKey={o} name={OUTCOMES[o].label} stackId="a" fill={OUTCOMES[o].fill} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </section>

      <section className="rounded-xl border bg-card p-4">
        <h3 className="mb-3 font-semibold">How each defence responded</h3>
        <ol className="space-y-2 text-sm">
          {steps.map((s) => (
            <li key={`${s.label}:${s.at}`} className="flex flex-wrap items-baseline justify-between gap-x-4">
              <span>{s.label}</span>
              <span className="shrink-0 text-right text-muted-foreground">
                {s.at ? (
                  <>
                    <span className="font-medium text-foreground">{formatOffset(incident.started, s.at)}</span>{' '}
                    <span className="hidden sm:inline">{formatDateTime(s.at)}</span>
                  </>
                ) : (
                  (s.note ?? 'didn’t happen')
                )}
              </span>
            </li>
          ))}
        </ol>
      </section>

      <section className="rounded-xl border bg-card">
        <h3 className="p-4 pb-2 font-semibold">What it asked for</h3>
        {/* Phones: one stacked row per path (the table's cells don't wrap, so it ran off the screen). */}
        <ul className="divide-y border-t sm:hidden">
          {d.paths.map((p) => (
            <li key={`${p.path}:${p.outcome}`} className="space-y-0.5 px-4 py-2">
              <div className="flex items-baseline justify-between gap-3">
                <span className="min-w-0 break-all font-mono text-xs">{p.path}</span>
                <span className="shrink-0 text-sm">{p.requests}</span>
              </div>
              <div className={`text-xs ${OUTCOMES[p.outcome].text}`}>
                {OUTCOMES[p.outcome].label} <span className="text-muted-foreground">({p.statuses.join(', ')})</span>
              </div>
              {p.hosts.some(Boolean) && (
                <div className="truncate text-xs text-muted-foreground">{p.hosts.filter(Boolean).join(', ')}</div>
              )}
            </li>
          ))}
        </ul>
        <Table className="hidden sm:table">
          <TableHeader>
            <TableRow>
              <TableHead>Path</TableHead>
              <TableHead>Got</TableHead>
              <TableHead className="text-right">Requests</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {d.paths.map((p) => (
              <TableRow key={`${p.path}:${p.outcome}`}>
                <TableCell className="max-w-[22rem]">
                  <div className="truncate font-mono text-xs" title={p.path}>{p.path}</div>
                  <div className="truncate text-xs text-muted-foreground">{p.hosts.filter(Boolean).join(', ')}</div>
                </TableCell>
                <TableCell className={`whitespace-normal text-xs ${OUTCOMES[p.outcome].text}`}>
                  {OUTCOMES[p.outcome].label} <span className="text-muted-foreground">({p.statuses.join(', ')})</span>
                </TableCell>
                <TableCell className="text-right">{p.requests}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </section>

      {/* min-w-0: a grid item is otherwise as wide as its longest line, so truncate never kicks in. */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="min-w-0 rounded-xl border bg-card p-4">
          <h3 className="mb-2 font-semibold">Rules it set off</h3>
          <ul className="space-y-1 text-sm">
            {d.events.map((e) => (
              <li key={`${e.rule_name}:${e.category}:${e.action_taken}`} className="flex justify-between gap-3">
                <span className="min-w-0 truncate" title={e.rule_name ?? ''}>
                  {e.rule_name ?? e.category}{' '}
                  <span className="text-xs text-muted-foreground">{e.action_taken}</span>
                </span>
                <span className="shrink-0 text-muted-foreground">{e.events}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="min-w-0 space-y-1 break-words rounded-xl border bg-card p-4 text-sm">
          <h3 className="mb-2 font-semibold">Who</h3>
          <p>
            {d.as_name ?? 'Unknown network'} {d.asn && <span className="text-muted-foreground">({d.asn})</span>}
          </p>
          {d.asn && (
            <Link href={`/dashboard/rules?tab=networks&asn=${encodeURIComponent(d.asn)}`} className="inline-flex items-center gap-1 text-primary hover:underline">
              <Ban className="h-3.5 w-3.5" /> Ban this network
            </Link>
          )}
          <p className="text-muted-foreground">
            {[d.country_name, d.is_datacenter ? 'data centre' : null, d.reverse_dns].filter(Boolean).join(' · ')}
          </p>
          {d.abuse_score !== null && <p className="text-muted-foreground">AbuseIPDB score {d.abuse_score}</p>}
          <p className="text-muted-foreground">Status now: {d.status?.replace(/_/g, ' ') ?? 'not tracked'}</p>
          {d.user_agents.length > 0 && (
            <ul className="mt-2 space-y-0.5">
              {d.user_agents.map((ua) => (
                <li key={ua} className="truncate font-mono text-xs text-muted-foreground" title={ua}>{ua}</li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </>
  )
}
