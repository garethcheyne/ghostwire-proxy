'use client'

import type { ColumnDef } from '@tanstack/react-table'
import type { DataTableFeatures } from '@/components/data-table'
import { ArrowUpDown, Ban, Globe, Trash2, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { IpAddress } from '@/components/ip-address'
import Link from 'next/link'

export interface ThreatEvent {
  id: string
  proxy_host_id: string | null
  client_ip: string
  rule_id: string | null
  rule_name: string | null
  category: string
  severity: string
  action_taken: string
  request_method: string | null
  request_uri: string | null
  matched_payload: string | null
  user_agent: string | null
  host: string | null
  timestamp: string
}

const severityColors: Record<string, string> = {
  critical: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/20',
  high: 'bg-orange-500/10 text-orange-700 dark:text-orange-400 border-orange-500/20',
  medium: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400 border-yellow-500/20',
  low: 'bg-blue-500/10 text-blue-600 dark:text-blue-400 border-blue-500/20',
}

const categoryColors: Record<string, string> = {
  sqli: 'bg-red-500/10 text-red-600 dark:text-red-400',
  xss: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  path_traversal: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400',
  rce: 'bg-purple-500/10 text-brand-2',
  scanner: 'bg-blue-500/10 text-blue-600 dark:text-blue-400',
  probe: 'bg-indigo-500/10 text-indigo-600 dark:text-indigo-400',
  sensitive_data: 'bg-cyan-500/10 text-brand',
  injection: 'bg-red-500/10 text-red-600 dark:text-red-400',
  recon: 'bg-slate-500/10 text-muted-foreground',
  dos: 'bg-amber-500/10 text-amber-700 dark:text-amber-400',
  blocked_ip: 'bg-red-500/10 text-red-600 dark:text-red-400',
  origin_bypass: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  edge_probe: 'bg-sky-500/10 text-sky-700 dark:text-sky-400',
}

export function createEventColumns(actions: {
  onBlock: (ip: string) => void
  onDelete: (id: string) => void
  onInvestigate?: (ip: string) => void
}): ColumnDef<DataTableFeatures, ThreatEvent>[] {
  // The table drops low-value columns below md (meta.className); phones get a card per row instead.
  return [
    {
      accessorKey: 'timestamp',
      // Cells are nowrap by default; on phones the date and time may stack.
      meta: { className: 'max-md:whitespace-normal', label: 'Time' },
      header: ({ column }) => (
        <Button variant="ghost" size="sm" className="h-8 -ml-3 text-xs"
          onClick={() => column.toggleSorting(column.getIsSorted() === 'asc')}>
          Time <ArrowUpDown className="ml-1 h-3 w-3" />
        </Button>
      ),
      cell: ({ row }) => {
        const d = row.getValue('timestamp') as string
        try {
          const date = new Date(d)
          return (
            <span className="text-xs text-muted-foreground md:whitespace-nowrap">
              {date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}{' '}
              {date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            </span>
          )
        } catch { return <span className="text-xs text-muted-foreground">{d}</span> }
      },
    },
    {
      accessorKey: 'client_ip',
      meta: { mobile: 'title' },
      header: 'IP Address',
      cell: ({ row }) => (
        <IpAddress ip={row.getValue('client_ip')} className="max-md:flex-wrap" />
      ),
      filterFn: 'includesString',
    },
    {
      accessorKey: 'host',
      meta: { className: 'hidden md:table-cell' },
      header: 'Host',
      cell: ({ row }) => {
        const host = row.getValue('host') as string | null
        if (!host) return <span className="text-xs text-muted-foreground">—</span>
        return (
          <span className="inline-flex items-center gap-1 text-xs px-1.5 py-0.5 rounded bg-brand/10 text-brand border border-brand/20 max-w-full md:max-w-32 2xl:max-w-40 truncate">
            <Globe className="h-3 w-3 shrink-0" />
            <span className="truncate">{host}</span>
          </span>
        )
      },
    },
    {
      accessorKey: 'category',
      meta: { className: 'hidden md:table-cell' },
      header: 'Category',
      cell: ({ row }) => {
        const cat = row.getValue('category') as string
        return (
          <span className={`text-xs px-2 py-0.5 rounded-full capitalize whitespace-nowrap ${categoryColors[cat] || 'bg-muted text-muted-foreground'}`}>
            {cat.replace(/_/g, ' ')}
          </span>
        )
      },
      filterFn: 'equals',
    },
    {
      accessorKey: 'severity',
      meta: { label: 'Severity' },
      header: ({ column }) => (
        <Button variant="ghost" size="sm" className="h-8 -ml-3 text-xs"
          onClick={() => column.toggleSorting(column.getIsSorted() === 'asc')}>
          Severity <ArrowUpDown className="ml-1 h-3 w-3" />
        </Button>
      ),
      cell: ({ row }) => {
        const sev = row.getValue('severity') as string
        return (
          <span className={`text-xs px-2 py-0.5 rounded-full border capitalize ${severityColors[sev] || severityColors.medium}`}>
            {sev}
          </span>
        )
      },
      filterFn: 'equals',
      sortFn: (rowA, rowB) => {
        const order = { critical: 4, high: 3, medium: 2, low: 1 }
        const a = order[rowA.getValue('severity') as keyof typeof order] || 0
        const b = order[rowB.getValue('severity') as keyof typeof order] || 0
        return a - b
      },
    },
    {
      accessorKey: 'action_taken',
      header: 'Action',
      cell: ({ row }) => {
        const action = row.getValue('action_taken') as string
        return (
          <span className={`text-xs px-2 py-0.5 rounded-full whitespace-nowrap ${
            action === 'blocked' ? 'bg-red-500/10 text-red-600 dark:text-red-400' : 'bg-slate-500/10 text-muted-foreground'
          }`}>
            {action}
          </span>
        )
      },
    },
    {
      accessorKey: 'rule_name',
      // Its own column only on very wide screens; below that it sits under the request, so the
      // table fits beside the sidebar without scrolling sideways.
      meta: { className: 'hidden 2xl:table-cell' },
      header: 'Rule',
      cell: ({ row }) => {
        const rule = row.getValue('rule_name') as string | null
        const ruleId = row.original.rule_id
        if (!rule) return <span className="text-xs text-muted-foreground">—</span>
        if (ruleId && !ruleId.startsWith('default-')) {
          return (
            <Link
              href={`/dashboard/rules?tab=waf&highlight=${ruleId}`}
              className="text-xs text-blue-600 dark:text-blue-400 hover:text-blue-600 dark:hover:text-blue-300 underline underline-offset-2 max-w-48 truncate block"
              title={`${rule} — Click to view/edit rule`}
            >
              {rule}
            </Link>
          )
        }
        return (
          <span className="text-xs text-muted-foreground max-w-48 truncate block" title={rule}>
            {rule}
          </span>
        )
      },
    },
    {
      accessorKey: 'request_uri',
      meta: { className: 'hidden md:table-cell' },
      header: 'Request',
      cell: ({ row }) => {
        const method = row.original.request_method
        const uri = row.getValue('request_uri') as string | null
        const rule = row.original.rule_name
        return (
          <>
            {uri ? (
              <code className="text-xs text-muted-foreground max-w-56 truncate block" title={`${method} ${uri}`}>
                <span className="text-foreground/70 font-medium">{method}</span> {uri}
              </code>
            ) : (
              <span className="text-xs text-muted-foreground">—</span>
            )}
            {/* The rule, where its own column is hidden (md to 2xl; phone cards list it already). */}
            {rule && (
              <span className="hidden md:block 2xl:hidden text-[11px] text-muted-foreground max-w-56 truncate" title={rule}>
                {rule}
              </span>
            )}
          </>
        )
      },
    },
    {
      id: 'actions',
      header: '',
      cell: ({ row }) => (
        <div className="flex items-center gap-1">
          {actions.onInvestigate && (
            <Button
              variant="ghost"
              size="icon"
              className="size-8 md:size-7 text-muted-foreground hover:text-blue-500"
              onClick={() => actions.onInvestigate!(row.original.client_ip)}
              title="Investigate IP"
            >
              <Search className="h-3.5 w-3.5" />
            </Button>
          )}
          <Button
            variant="ghost"
            size="icon"
            className="size-8 md:size-7 text-muted-foreground hover:text-red-500"
            onClick={() => actions.onBlock(row.original.client_ip)}
            title="Block IP"
          >
            <Ban className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="size-8 md:size-7 text-muted-foreground hover:text-red-500"
            onClick={() => actions.onDelete(row.original.id)}
            title="Delete event"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      ),
      enableSorting: false,
    },
  ]
}
