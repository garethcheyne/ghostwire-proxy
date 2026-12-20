'use client'

import { useState } from 'react'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { IpAddress } from '@/components/ip-address'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { IncidentSheet } from '@/components/security/incident-sheet'
import { formatDateTime } from '@/lib/utils'
import {
  OUTCOMES,
  formatAfter,
  formatOffset,
  useIncidents,
  type Incident,
  type SecurityPeriod,
} from '@/lib/queries/security'

const PAGE = 25

/** Enter or Space on a clickable row opens it, but not keys pressed on a control inside it
 *  (the IP chip and its menu), which bubble up to the row. */
function openOnKey(e: React.KeyboardEvent, open: () => void) {
  if (e.target !== e.currentTarget) return
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault()
    open()
  }
}

/** The Security page's attack list: one row per burst from one IP; a row opens its IncidentSheet. */
export function IncidentList({ period }: { period: SecurityPeriod }) {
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
          {/* Below lg (phones, tablets, a narrow window beside the sidebar) one stacked row per attack:
              the table's cells don't wrap, so it ran off the screen. */}
          <ul className="divide-y border-t lg:hidden">
            {data.items.map((i) => (
              <li
                key={`${i.ip}:${i.started}`}
                role="button"
                tabIndex={0}
                className="cursor-pointer space-y-1.5 px-4 py-3 hover:bg-muted/50"
                onClick={() => setOpen(i)}
                onKeyDown={(e) => openOnKey(e, () => setOpen(i))}
              >
                <div className="flex items-center justify-between gap-2">
                  <div onClick={(e) => e.stopPropagation()}>
                    <IpAddress ip={i.ip} countryCode={i.country_code ?? undefined} countryName={i.country_name ?? undefined} />
                  </div>
                  <span className={`shrink-0 rounded border px-1 text-xs severity-${i.severity}`}>{i.severity}</span>
                </div>
                <div className="truncate text-xs text-muted-foreground">
                  {formatDateTime(i.started)} · {formatAfter(i.started, i.ended)} · {i.as_name ?? 'Unknown network'}
                </div>
                <OutcomeBar i={i} />
              </li>
            ))}
          </ul>
          <Table className="hidden lg:table">
            <TableHeader>
              <TableRow>
                <TableHead className="sm:pl-6">When</TableHead>
                <TableHead>Attacker</TableHead>
                <TableHead className="hidden 2xl:table-cell">Went for</TableHead>
                <TableHead>What it got</TableHead>
                <TableHead className="hidden xl:table-cell">Defences</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((i) => (
                <TableRow
                  key={`${i.ip}:${i.started}`}
                  className="cursor-pointer"
                  onClick={() => setOpen(i)}
                  tabIndex={0}
                  onKeyDown={(e) => openOnKey(e, () => setOpen(i))}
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
                  <TableCell className="hidden max-w-[16rem] align-top 2xl:table-cell">
                    <div className="truncate text-sm">{i.categories.map((c) => c.replace(/_/g, ' ')).join(', ')}</div>
                    <div className="truncate text-xs text-muted-foreground">{i.hosts.join(', ')}</div>
                  </TableCell>
                  <TableCell className="align-top">
                    <OutcomeBar i={i} />
                  </TableCell>
                  <TableCell className="hidden align-top text-xs xl:table-cell">
                    <DefenceTimes i={i} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <div className="flex flex-wrap items-center justify-between gap-2 p-4 text-sm text-muted-foreground sm:px-6">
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
    ['Proxy', formatOffset(i.started, i.first_blocked_at ?? i.block_decided_at)],
    ...i.firewalls.map(
      (f) => [f.firewall, f.status === 'pushed' ? formatOffset(i.started, f.pushed_at) : null, f.status] as [string, string | null, string]
    ),
  ]
  if (!i.block_decided_at && !i.firewalls.length) return <span className="text-muted-foreground">Not blocked ({i.status?.replace(/_/g, ' ') ?? 'not tracked'})</span>
  return (
    <ul className="space-y-0.5">
      {rows.map(([name, after, status]) => (
        <li key={name} className="whitespace-nowrap">
          {name}:{' '}
          {after ? (
            <span className="text-foreground">{after}</span>
          ) : (
            <span className="text-amber-700 dark:text-amber-400">{status === 'pending' ? 'pending' : '—'}</span>
          )}
        </li>
      ))}
    </ul>
  )
}
