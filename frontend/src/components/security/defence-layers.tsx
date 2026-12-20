'use client'

import Link from 'next/link'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { formatDateTime } from '@/lib/utils'
import { formatSeconds, type SecurityOverview } from '@/lib/queries/security'

const FIREWALL_TYPES: Record<string, string> = {
  unifi: 'UniFi',
  routeros: 'RouterOS',
  pfsense: 'pfSense',
  opnsense: 'OPNsense',
  cloudflare: 'Cloudflare WAF',
}

/** Each defence layer (the proxy, then every firewall) with its ban counts, backlog and delay. */
export function Defences({ o }: { o: SecurityOverview }) {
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
            <TableHead className="hidden lg:table-cell">State</TableHead>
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
            <TableCell className="hidden text-sm text-green-600 lg:table-cell dark:text-green-400">Active</TableCell>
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
              <TableCell className="hidden max-w-[18rem] whitespace-normal text-sm lg:table-cell">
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
