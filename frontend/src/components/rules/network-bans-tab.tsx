'use client'

import { useState, type ReactNode } from 'react'
import Link from 'next/link'
import { AlertTriangle, Ban, Loader2, Network, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { useConfirm } from '@/components/confirm-dialog'
import { useDebounced } from '@/lib/use-debounced'
import { useSession } from '@/lib/auth-client'
import { formatDateTime } from '@/lib/utils'
import {
  type NetworkAttackers,
  type NetworkBanList,
  useBanNetwork,
  useNetworkBans,
  useNetworkLookup,
  useNetworkSuggestions,
  useUnbanNetwork,
} from '@/lib/queries/network-bans'

function attackers(a: NetworkAttackers) {
  if (!a.ips) return 'No attackers seen'
  return `${a.ips.toLocaleString()} attacking IP${a.ips === 1 ? '' : 's'}, ${a.blocked_ips.toLocaleString()} blocked · ${a.events.toLocaleString()} events`
}

/**
 * Rules → Networks: ban a whole network (ASN) at once. The proxy refuses its requests and
 * Cloudflare firewalls block it at the edge (services/network_ban.py in the API).
 * `initial` prefills the form (?asn= from an incident's "Ban network").
 */
export function NetworkBansTab({ initial = '' }: { initial?: string }) {
  const { data, isLoading, isError, refetch } = useNetworkBans()
  // Banning, unbanning and the ban form's lookup are admin-only in the API.
  const { data: session } = useSession()
  const isAdmin = session?.user?.role === 'admin'

  if (isLoading) return <ContentSkeleton rows={4} />
  if (isError || !data) return <LoadError what="banned networks" onRetry={() => refetch()} />

  return (
    <div className="space-y-6">
      <p className="max-w-3xl text-sm text-muted-foreground">
        Ban every address a network (autonomous system) announces: a cloud whose scanners keep coming back from new
        addresses, say. The proxy refuses their requests on every host within a minute, and Cloudflare firewalls block
        them at the edge. A ban that would cut off your own access is refused.
      </p>
      <Enforcement e={data.enforcement} />
      {isAdmin && <AddBan initial={initial} />}
      <Suggestions canBan={isAdmin} />
      <Banned data={data} canUnban={isAdmin} />
    </div>
  )
}

function Enforcement({ e }: { e: NetworkBanList['enforcement'] }) {
  return (
    <section className="rounded-xl border bg-card">
      <h2 className="p-4 pb-2 font-semibold sm:px-6">Where bans apply</h2>
      <ul className="divide-y border-t text-sm">
        <Layer name="Proxy" what="Every host, using the DB-IP ASN database">
          {e.proxy.installed ? (
            <span className="text-green-600 dark:text-green-400">
              Active
              {e.proxy.last_modified && (
                <span className="text-muted-foreground"> · database from {formatDateTime(e.proxy.last_modified)}</span>
              )}
            </span>
          ) : (
            <span className="text-amber-700 dark:text-amber-400">
              Waiting for the ASN database (downloaded within a day of an upgrade)
            </span>
          )}
        </Layer>
        {e.cloudflare.map((c) => (
          <Layer key={c.id} name={c.name} what="Cloudflare WAF, rule “Ghostwire Block”">
            {c.synced ? (
              <span className="text-green-600 dark:text-green-400">Up to date</span>
            ) : (
              <span className="text-amber-700 dark:text-amber-400">Updating (within a minute)</span>
            )}
          </Layer>
        ))}
        {e.cloudflare.length === 0 && (
          <Layer name="Cloudflare">
            <span className="text-muted-foreground">
              Not connected. <Link href="/dashboard/firewalls" className="text-primary hover:underline">Add a Cloudflare firewall</Link> to block banned networks at the edge too.
            </span>
          </Layer>
        )}
        {e.other_firewalls.length > 0 && (
          <Layer name={e.other_firewalls.join(', ')}>
            <span className="text-muted-foreground">
              Not used: a network can announce thousands of address ranges, more than a router’s list holds.
            </span>
          </Layer>
        )}
      </ul>
    </section>
  )
}

/** One defence layer: its name on the left and its state on the right, stacked on phones. */
function Layer({ name, what, children }: { name: string; what?: string; children: ReactNode }) {
  return (
    <li className="flex flex-col gap-1 px-4 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-6 sm:px-6">
      <div className="min-w-0">
        <div className="font-medium">{name}</div>
        {what && <div className="text-xs text-muted-foreground">{what}</div>}
      </div>
      <div className="sm:max-w-[60%] sm:text-right">{children}</div>
    </li>
  )
}

function AddBan({ initial }: { initial: string }) {
  const [query, setQuery] = useState(initial)
  const [reason, setReason] = useState('')
  const q = useDebounced(query.trim(), 400)
  const lookup = useNetworkLookup(q)
  const ban = useBanNetwork()
  // Not placeholder data: while a new lookup runs, the last one's answer is still shown by
  // react-query (keepPreviousData), and banning it would ban the wrong network.
  const found = q && !lookup.isError && !lookup.isPlaceholderData ? lookup.data : undefined
  const detail = (lookup.error as (Error & { response?: { data?: { detail?: unknown } } }) | null)?.response?.data?.detail
  // FastAPI's own validation errors are a list of objects, not a sentence.
  const lookupError = lookup.isError ? (typeof detail === 'string' ? detail : 'Couldn’t look that up. Try an AS number or an IP address.') : null

  const submit = () => {
    if (!found) return
    ban.mutate(
      { asn: found.asn, reason: reason.trim() || undefined },
      {
        onSuccess: () => {
          setQuery('')
          setReason('')
        },
      }
    )
  }

  return (
    <section className="space-y-4 rounded-xl border bg-card p-4 sm:p-6">
      <h2 className="font-semibold">Ban a network</h2>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="network-ban-q">AS number or an IP address on it</Label>
          <Input
            id="network-ban-q"
            placeholder="AS396982 or 34.34.226.27"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            autoComplete="off"
            maxLength={64}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="network-ban-reason">Reason (optional)</Label>
          <Input
            id="network-ban-reason"
            placeholder="Repeated scans from new addresses"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={2000}
          />
        </div>
      </div>

      {q && (
        <div className="rounded-lg border bg-muted/40 p-3 text-sm">
          {lookup.isFetching && !lookup.isError ? (
            <span className="flex items-center gap-2 text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Looking it up…</span>
          ) : lookupError ? (
            <span className="text-red-600 dark:text-red-400">{lookupError}</span>
          ) : found ? (
            <div className="space-y-1">
              <div className="font-medium">
                AS{found.asn} · {found.name ?? 'Unknown network'}
                {found.ip && <span className="font-normal text-muted-foreground"> (from {found.ip})</span>}
              </div>
              <div className="text-muted-foreground">{attackers(found)}</div>
              {found.banned && <div className="text-muted-foreground">Already banned.</div>}
              {found.not_bannable && (
                <div className="flex items-start gap-2 text-red-600 dark:text-red-400">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> {found.not_bannable}
                </div>
              )}
            </div>
          ) : null}
        </div>
      )}

      <Button
        onClick={submit}
        disabled={!found || found.banned || !!found.not_bannable || ban.isPending || lookup.isFetching || q !== query.trim()}
      >
        {ban.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Ban className="h-4 w-4" />}
        Ban network
      </Button>
    </section>
  )
}

function Suggestions({ canBan }: { canBan: boolean }) {
  const { data = [] } = useNetworkSuggestions()
  const ban = useBanNetwork()
  const confirm = useConfirm()
  if (data.length === 0) return null

  const onBan = async (asn: number, name: string | null) => {
    const ok = await confirm({
      title: `Ban AS${asn}?`,
      description: `Every address ${name ?? 'this network'} announces will be refused by the proxy, and blocked by Cloudflare firewalls.`,
      confirmLabel: 'Ban network',
      variant: 'destructive',
    })
    if (ok) ban.mutate({ asn, reason: 'Suggested: several blocked attackers' })
  }

  return (
    <section className="rounded-xl border bg-card">
      <div className="p-4 pb-2 sm:px-6">
        <h2 className="font-semibold">Suggested</h2>
        <p className="text-sm text-muted-foreground">Networks three or more blocked attackers came from in the last 30 days.</p>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="sm:pl-6">Network</TableHead>
            <TableHead className="text-right">Blocked IPs</TableHead>
            <TableHead className="hidden text-right sm:table-cell">Events</TableHead>
            <TableHead className="hidden md:table-cell">Last seen</TableHead>
            <TableHead className="w-0" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {data.map((s) => (
            <TableRow key={s.asn}>
              <TableCell className="whitespace-normal break-words sm:pl-6">
                <div className="font-medium">{s.name ?? 'Unknown network'}</div>
                <div className="font-mono text-xs text-muted-foreground">AS{s.asn}</div>
              </TableCell>
              <TableCell className="text-right">{s.blocked_ips.toLocaleString()} <span className="text-muted-foreground">of {s.ips}</span></TableCell>
              <TableCell className="hidden text-right sm:table-cell">{s.events.toLocaleString()}</TableCell>
              <TableCell className="hidden text-sm md:table-cell">{s.last_seen ? formatDateTime(s.last_seen) : '—'}</TableCell>
              <TableCell className="pr-4 sm:pr-6">
                {canBan && (
                  <Button size="sm" variant="outline" onClick={() => onBan(s.asn, s.name)} disabled={ban.isPending}>
                    <Ban className="h-4 w-4" /> Ban
                  </Button>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </section>
  )
}

function Banned({ data, canUnban }: { data: NetworkBanList; canUnban: boolean }) {
  const unban = useUnbanNetwork()
  const confirm = useConfirm()

  return (
    <section className="rounded-xl border bg-card">
      <h2 className="p-4 pb-2 font-semibold sm:px-6">Banned networks</h2>
      {data.items.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-4 pb-8 pt-4 text-center text-sm text-muted-foreground">
          <Network className="h-8 w-8" />
          No network is banned.
        </div>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="sm:pl-6">Network</TableHead>
              <TableHead className="hidden md:table-cell">Attackers seen</TableHead>
              <TableHead className="hidden lg:table-cell">Reason</TableHead>
              <TableHead className="hidden sm:table-cell">Banned</TableHead>
              <TableHead className="w-0" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {data.items.map((b) => (
              <TableRow key={b.id}>
                <TableCell className="whitespace-normal break-words sm:pl-6">
                  <div className="font-medium">{b.name ?? 'Unknown network'}</div>
                  <div className="font-mono text-xs text-muted-foreground">AS{b.asn}</div>
                </TableCell>
                <TableCell className="hidden text-sm md:table-cell">{attackers(b)}</TableCell>
                <TableCell className="hidden max-w-[16rem] truncate text-sm lg:table-cell" title={b.reason ?? undefined}>
                  {b.reason ?? <span className="text-muted-foreground">—</span>}
                </TableCell>
                <TableCell className="hidden text-sm sm:table-cell">
                  {b.created_at ? formatDateTime(b.created_at) : '—'}
                  {b.created_by && <div className="text-xs text-muted-foreground">{b.created_by}</div>}
                </TableCell>
                <TableCell className="pr-4 sm:pr-6">
                  {canUnban && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Unban AS${b.asn}`}
                      disabled={unban.isPending}
                      onClick={async () => {
                        const ok = await confirm({
                          title: `Unban AS${b.asn}?`,
                          description: `${b.name ?? 'This network'} will reach your sites again, apart from addresses that are banned on their own.`,
                          confirmLabel: 'Unban',
                        })
                        if (ok) unban.mutate(b)
                      }}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  )
}
