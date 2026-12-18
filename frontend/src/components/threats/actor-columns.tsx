'use client'

import type { ColumnDef } from '@tanstack/react-table'
import type { DataTableFeatures } from '@/components/data-table'
import { ArrowUpDown, Ban, Unlock, Trash2, ChevronDown, ChevronUp, Search, Flame } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { IpAddress } from '@/components/ip-address'

export interface ThreatActor {
  id: string
  ip_address: string
  total_events: number
  threat_score: number
  first_seen: string
  last_seen: string
  current_status: string
  temp_block_until: string | null
  perm_blocked_at: string | null
  firewall_banned_at: string | null
  country_code: string | null
  country_name: string | null
  tags: string[]
  notes: string | null
}

const statusColors: Record<string, string> = {
  monitored: 'bg-slate-500/10 text-muted-foreground',
  warned: 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400',
  temp_blocked: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  perm_blocked: 'bg-red-500/10 text-red-600 dark:text-red-400',
  firewall_banned: 'bg-purple-500/10 text-brand-2',
}

function formatDate(d: string): string {
  try {
    return new Date(d).toLocaleString(undefined, {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
    })
  } catch { return d }
}

export function createActorColumns(actions: {
  onBlock: (ip: string) => void
  onUnblock: (ip: string) => void
  onFirewallBan?: (ip: string) => void
  onDelete: (id: string, ip: string) => void
  onToggleExpand: (ip: string) => void
  onInvestigate?: (ip: string) => void
  expandedIp: string | null
  firewallAvailable?: boolean
  enableSelection?: boolean
}): ColumnDef<DataTableFeatures, ThreatActor>[] {
  // The table drops low-value columns below md (meta.className); phones get a card per row instead.
  return [
    // Row selection checkbox (only when enabled)
    ...(actions.enableSelection ? [{
      id: 'select',
      header: ({ table }: any) => (
        <Checkbox
          checked={table.getIsAllPageRowsSelected() || (table.getIsSomePageRowsSelected() && 'indeterminate')}
          onCheckedChange={(value) => table.toggleAllPageRowsSelected(!!value)}
          aria-label="Select all"
          className="translate-y-[2px]"
        />
      ),
      cell: ({ row }: any) => (
        <Checkbox
          checked={row.getIsSelected()}
          onCheckedChange={(value) => row.toggleSelected(!!value)}
          aria-label="Select row"
          className="translate-y-[2px]"
        />
      ),
      enableSorting: false,
      enableHiding: false,
    } as ColumnDef<DataTableFeatures, ThreatActor>] : []),
    {
      accessorKey: 'ip_address',
      header: 'IP Address',
      cell: ({ row }) => {
        const actor = row.original
        return (
          <IpAddress ip={actor.ip_address} countryCode={actor.country_code} countryName={actor.country_name} className="max-md:flex-wrap" />
        )
      },
      filterFn: 'includesString',
    },
    {
      accessorKey: 'country_name',
      // The IP's country badge already says it; the full name gets a column on very wide screens.
      meta: { className: 'hidden 2xl:table-cell' },
      header: 'Country',
      cell: ({ row }) => {
        const name = row.getValue('country_name') as string | null
        return <span className="text-xs text-muted-foreground">{name || '—'}</span>
      },
    },
    {
      accessorKey: 'current_status',
      header: 'Status',
      cell: ({ row }) => {
        const status = row.getValue('current_status') as string
        return (
          <span className={`text-xs px-2 py-0.5 rounded-full capitalize whitespace-nowrap ${statusColors[status] || statusColors.monitored}`}>
            {status.replace(/_/g, ' ')}
          </span>
        )
      },
      filterFn: 'equals',
    },
    {
      accessorKey: 'threat_score',
      meta: { label: 'Score' },
      header: ({ column }) => (
        <Button variant="ghost" size="sm" className="h-8 -ml-3 text-xs"
          onClick={() => column.toggleSorting(column.getIsSorted() === 'asc')}>
          Score <ArrowUpDown className="ml-1 h-3 w-3" />
        </Button>
      ),
      cell: ({ row }) => {
        const score = row.getValue('threat_score') as number
        const color = score >= 100 ? 'text-red-600 dark:text-red-400' : score >= 50 ? 'text-orange-700 dark:text-orange-400' : score >= 25 ? 'text-yellow-700 dark:text-yellow-400' : 'text-muted-foreground'
        return <span className={`text-sm font-semibold tabular-nums ${color}`}>{score}</span>
      },
    },
    {
      accessorKey: 'total_events',
      meta: { className: 'hidden md:table-cell', label: 'Events' },
      header: ({ column }) => (
        <Button variant="ghost" size="sm" className="h-8 -ml-3 text-xs"
          onClick={() => column.toggleSorting(column.getIsSorted() === 'asc')}>
          Events <ArrowUpDown className="ml-1 h-3 w-3" />
        </Button>
      ),
      cell: ({ row }) => {
        const actor = row.original
        const isExpanded = actions.expandedIp === actor.ip_address
        return (
          <Button
            variant="ghost"
            size="xs"
            onClick={() => actions.onToggleExpand(actor.ip_address)}
            className="-ml-2 text-muted-foreground"
            aria-expanded={isExpanded}
            title={isExpanded ? 'Hide events' : 'Show events'}
          >
            {isExpanded ? <ChevronUp /> : <ChevronDown />}
            <span className="underline underline-offset-2 tabular-nums">{actor.total_events}</span>
          </Button>
        )
      },
    },
    {
      accessorKey: 'first_seen',
      meta: { className: 'hidden md:table-cell' },
      header: 'First Seen',
      cell: ({ row }) => (
        <span className="text-xs text-muted-foreground whitespace-nowrap">
          {formatDate(row.getValue('first_seen'))}
        </span>
      ),
    },
    {
      accessorKey: 'last_seen',
      meta: { className: 'hidden md:table-cell', label: 'Last seen' },
      header: ({ column }) => (
        <Button variant="ghost" size="sm" className="h-8 -ml-3 text-xs"
          onClick={() => column.toggleSorting(column.getIsSorted() === 'asc')}>
          Last Seen <ArrowUpDown className="ml-1 h-3 w-3" />
        </Button>
      ),
      cell: ({ row }) => (
        <span className="text-xs text-muted-foreground whitespace-nowrap">
          {formatDate(row.getValue('last_seen'))}
        </span>
      ),
    },
    {
      accessorKey: 'tags',
      meta: { className: 'hidden md:table-cell' },
      header: 'Tags',
      cell: ({ row }) => {
        const tags = row.getValue('tags') as string[]
        if (!tags || tags.length === 0) return <span className="text-xs text-muted-foreground">—</span>
        return (
          <div className="flex items-center gap-1 flex-wrap">
            {tags.slice(0, 3).map((tag) => (
              <span key={tag} className="text-xs px-1.5 py-0.5 rounded bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/20">
                {tag}
              </span>
            ))}
            {tags.length > 3 && (
              <span className="text-xs text-muted-foreground">+{tags.length - 3}</span>
            )}
          </div>
        )
      },
      enableSorting: false,
    },
    {
      id: 'actions',
      header: '',
      cell: ({ row }) => {
        const actor = row.original
        const isBlocked = actor.current_status === 'perm_blocked' || actor.current_status === 'temp_blocked' || actor.current_status === 'firewall_banned'
        return (
          <div className="flex items-center gap-1">
            {actions.onInvestigate && (
              <Button
                variant="ghost"
                size="sm"
                className="h-8 md:h-7 text-xs text-blue-600 dark:text-blue-400 hover:text-blue-600 dark:hover:text-blue-400 hover:bg-blue-500/10"
                onClick={() => actions.onInvestigate!(actor.ip_address)}
                title="Investigate IP"
              >
                <Search className="h-3.5 w-3.5 mr-1" />
                <span>Intel</span>
              </Button>
            )}
            {isBlocked ? (
              <Button
                variant="ghost"
                size="sm"
                className="h-8 md:h-7 text-xs text-green-600 dark:text-green-400 hover:text-green-600 dark:hover:text-green-400 hover:bg-green-500/10"
                onClick={() => actions.onUnblock(actor.ip_address)}
              >
                <Unlock className="h-3.5 w-3.5 mr-1" />
                <span>Unblock</span>
              </Button>
            ) : (
              <Button
                variant="ghost"
                size="sm"
                className="h-8 md:h-7 text-xs text-red-600 dark:text-red-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-500/10"
                onClick={() => actions.onBlock(actor.ip_address)}
              >
                <Ban className="h-3.5 w-3.5 mr-1" />
                <span>Block</span>
              </Button>
            )}
            {actor.current_status !== 'firewall_banned' && (
              <Button
                variant="ghost"
                size="sm"
                className={`h-8 md:h-7 text-xs ${
                  actions.firewallAvailable
                    ? 'text-brand-2 hover:text-brand-2 hover:bg-purple-500/10'
                    : 'text-muted-foreground/40 cursor-not-allowed'
                }`}
                onClick={() => actions.firewallAvailable && actions.onFirewallBan?.(actor.ip_address)}
                disabled={!actions.firewallAvailable}
                title={actions.firewallAvailable ? 'Push IP to network firewall' : 'No firewall connectors configured — add one in Settings → Firewalls'}
              >
                <Flame className="h-3.5 w-3.5 mr-1" />
                <span>FW Ban</span>
              </Button>
            )}
            <Button
              variant="ghost"
              size="icon"
              className="size-8 md:size-7 text-muted-foreground hover:text-red-500"
              onClick={() => actions.onDelete(actor.id, actor.ip_address)}
              title="Delete actor"
            >
              <Trash2 className="h-3.5 w-3.5" />
            </Button>
          </div>
        )
      },
      enableSorting: false,
    },
  ]
}
