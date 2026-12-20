'use client'

import { useState } from 'react'
import Link from 'next/link'
import { GlobeLock as HeaderIcon, MoreHorizontal, Pencil, Plus, RefreshCw, Trash2, TriangleAlert, Wand2 } from 'lucide-react'
import { PageHeader } from '@/components/page-header'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { useConfirm } from '@/components/confirm-dialog'
import { EdgeBadge, EdgeSettings } from '@/components/proxy-hosts/edge-settings'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Badge } from '@/components/ui/badge'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from '@/components/ui/empty'
import { Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle } from '@/components/ui/modal'
import { useAllProxyHosts } from '@/lib/queries/proxy-hosts'
import {
  coveringDomain,
  useApplyEdgeDomain,
  useDeleteEdgeDomain,
  useDnsStatus,
  useEdgeDomains,
  useEdgeProviders,
  useRefreshEdgeRanges,
  useSaveEdgeDomain,
  type EdgeDomain,
  type EdgeSettingsValue,
} from '@/lib/queries/edge'
import { formatDateTime } from '@/lib/utils'

const EMPTY: EdgeSettingsValue & { domain: string } = {
  domain: '',
  cdn_provider: 'cloudflare',
  origin_lock: false,
  origin_lock_allow_lan: true,
}

export default function DomainsPage() {
  const confirm = useConfirm()
  const { data: domains, isLoading, isError, refetch } = useEdgeDomains()
  const { data: providerData } = useEdgeProviders()
  const { data: allHosts } = useAllProxyHosts()
  const save = useSaveEdgeDomain()
  const remove = useDeleteEdgeDomain()
  const apply = useApplyEdgeDomain()
  const refresh = useRefreshEdgeRanges()

  const [editing, setEditing] = useState<EdgeDomain | null>(null)
  const [open, setOpen] = useState(false)
  const [form, setForm] = useState(EMPTY)

  const openCreate = () => {
    setEditing(null)
    setForm(EMPTY)
    setOpen(true)
  }
  const openEdit = (d: EdgeDomain) => {
    setEditing(d)
    setForm({ domain: d.domain, cdn_provider: d.cdn_provider, origin_lock: d.origin_lock, origin_lock_allow_lan: d.origin_lock_allow_lan })
    setOpen(true)
  }
  const submit = async () => {
    const { domain, ...edge } = form
    await save.mutateAsync(editing ? { id: editing.id, ...edge } : { domain, ...edge })
    setOpen(false)
  }

  const onDelete = async (d: EdgeDomain) => {
    if (
      !(await confirm({
        title: `Remove the ${d.domain} defaults?`,
        description: 'Its hosts keep the settings they have now. New hosts on the domain will start reached directly.',
        variant: 'destructive',
        confirmLabel: 'Remove',
      }))
    )
      return
    remove.mutate(d.id)
  }

  const lockable = (providerData?.providers ?? []).filter((p) => p.lockable)
  const uncovered = (allHosts ?? []).filter((h) => !coveringDomain(h.domain_names, domains ?? []))

  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="Domains"
        description="Say once what sits in front of each domain and whether its hosts only accept traffic from it. New hosts start with these settings; Apply brings existing hosts in line. Leave out domains you don't control."
        actions={
          <Button size="lg" onClick={openCreate}>
            <Plus className="h-4 w-4" />
            Add domain
          </Button>
        }
      />

      {lockable.length > 0 && (
        <div className="rounded-xl border bg-card p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-sm">
            <span className="font-medium">Edge ranges: </span>
            <span className="text-muted-foreground">
              {lockable.map((p) => `${p.label} ${p.range_count} ranges`).join(' · ')}
              {' · '}
              {providerData?.ranges_updated_at
                ? `fetched ${formatDateTime(providerData.ranges_updated_at)}, checked daily`
                : 'bundled snapshot, not fetched yet'}
            </span>
          </div>
          <Button variant="outline" size="sm" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
            <RefreshCw className={`h-4 w-4 ${refresh.isPending ? 'animate-spin' : ''}`} />
            Refresh now
          </Button>
        </div>
      )}

      {isLoading ? (
        <ContentSkeleton rows={3} />
      ) : isError ? (
        <LoadError what="domains" onRetry={() => refetch()} />
      ) : !domains?.length ? (
        <Empty className="border border-solid bg-card">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <HeaderIcon />
            </EmptyMedia>
            <EmptyTitle>No domain defaults yet</EmptyTitle>
            <EmptyDescription>
              Add a domain you run through a CDN, such as example.com behind Cloudflare, so every host on it is set
              up the same way.
            </EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button onClick={openCreate}>
              <Plus className="h-4 w-4" />
              Add domain
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <div className="space-y-4">
          {domains.map((d) => (
            <DomainCard
              key={d.id}
              domain={d}
              onEdit={() => openEdit(d)}
              onDelete={() => onDelete(d)}
              onApply={async (problems) => {
                const differing = d.hosts.filter((h) => !h.matches).length
                const lockNote = d.origin_lock
                  ? ' Only the CDN' + (d.origin_lock_allow_lan ? ' and your local network' : '') + ' will be able to reach them.'
                  : ''
                const dnsNote = problems.length
                  ? ` Warning: ${problems.join(', ')} ${problems.length === 1 ? "isn't" : "aren't"} proxied, so ${problems.length === 1 ? 'it' : 'they'} would go offline.`
                  : ''
                if (
                  !(await confirm({
                    title: `Apply the ${d.domain} defaults?`,
                    description: `${differing} host${differing === 1 ? '' : 's'} will be updated.${lockNote}${dnsNote}`,
                    confirmLabel: 'Apply',
                    variant: problems.length ? 'destructive' : 'default',
                  }))
                )
                  return
                apply.mutate(d.id)
              }}
              applying={apply.isPending && apply.variables === d.id}
            />
          ))}
        </div>
      )}

      {domains && domains.length > 0 && uncovered.length > 0 && (
        <div className="rounded-xl border bg-card p-4 space-y-3">
          <div>
            <h2 className="text-sm font-medium">Hosts on no domain here</h2>
            <p className="text-xs text-muted-foreground">
              Each keeps its own settings (Hosts → Edit → Advanced).
            </p>
          </div>
          <ul className="divide-y">
            {uncovered.map((h) => (
              <li key={h.id} className="py-2 flex flex-wrap items-center justify-between gap-2 text-sm">
                <span className="wrap-anywhere" data-private="domain">
                  {h.domain_names.join(', ')}
                </span>
                <EdgeBadge host={h} />
              </li>
            ))}
          </ul>
        </div>
      )}

      <Modal open={open} onOpenChange={setOpen} size="lg">
        <ModalHeader>
          <ModalTitle>{editing ? `Defaults for ${editing.domain}` : 'Add domain'}</ModalTitle>
        </ModalHeader>
        <ModalBody className="space-y-5">
          {!editing && (
            <label className="block space-y-1">
              <span className="block text-sm font-medium">Domain</span>
              <Input
                value={form.domain}
                onChange={(e) => setForm({ ...form, domain: e.target.value })}
                placeholder="example.com"
                autoFocus
              />
              <span className="block text-xs text-muted-foreground">
                Covers the domain and every name under it. A more specific domain (lab.example.com) wins over
                example.com.
              </span>
            </label>
          )}
          <EdgeSettings
            value={form}
            onChange={(edge) => setForm({ ...form, ...edge })}
            dnsNames={(editing?.hosts ?? []).flatMap((h) => h.domain_names)}
          />
          {editing && (
            <p className="text-xs text-muted-foreground">
              Saving changes the defaults only. Use Apply on the domain to update its existing hosts.
            </p>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" size="lg" onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button size="lg" onClick={submit} disabled={save.isPending || (!editing && !form.domain.trim())}>
            {editing ? 'Save' : 'Add'}
          </Button>
        </ModalFooter>
      </Modal>
    </div>
  )
}

function DomainCard({
  domain: d,
  onEdit,
  onDelete,
  onApply,
  applying,
}: {
  domain: EdgeDomain
  onEdit: () => void
  onDelete: () => void
  onApply: (notProxied: string[]) => void
  applying: boolean
}) {
  const names = d.hosts.flatMap((h) => h.domain_names)
  const { data: dns } = useDnsStatus(names, d.origin_lock)
  const notProxied = Object.entries(dns ?? {})
    .filter(([, s]) => s === 'dns_only' || s === 'missing')
    .map(([n]) => n)
  const differing = d.hosts.filter((h) => !h.matches)

  return (
    <div className="rounded-xl border bg-card p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold wrap-anywhere" data-private="domain">
              {d.domain}
            </span>
            <EdgeBadge host={d} />
          </div>
          <p className="text-xs text-muted-foreground">
            {d.hosts.length === 0
              ? 'No hosts on this domain yet. New ones will start with these settings.'
              : differing.length === 0
                ? `All ${d.hosts.length} host${d.hosts.length === 1 ? '' : 's'} have these settings.`
                : `${d.hosts.length - differing.length} of ${d.hosts.length} hosts have these settings.`}
          </p>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {differing.length > 0 && (
            <Button size="sm" onClick={() => onApply(notProxied)} disabled={applying}>
              <Wand2 className="h-4 w-4" />
              Apply to {differing.length} host{differing.length === 1 ? '' : 's'}
            </Button>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon" title="More actions" aria-label="More actions">
                <MoreHorizontal className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-44">
              <DropdownMenuItem onClick={onEdit}>
                <Pencil className="h-4 w-4" />
                Edit defaults
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={onDelete} className="text-destructive focus:text-destructive">
                <Trash2 className="h-4 w-4" />
                Remove
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {d.hosts.length > 0 && (
        <ul className="divide-y border-t">
          {d.hosts.map((h) => {
            const offline = h.domain_names.filter((n) => notProxied.includes(n.toLowerCase()))
            return (
              <li key={h.id} className="py-2 flex flex-wrap items-center justify-between gap-2 text-sm">
                <span className="min-w-0 wrap-anywhere">
                  <Link href="/dashboard/proxy-hosts" className="hover:text-primary" data-private="domain">
                    {h.domain_names.join(', ')}
                  </Link>
                  {!h.enabled && <span className="ml-2 text-xs text-muted-foreground">disabled</span>}
                  {offline.length > 0 && (
                    <span className="ml-2 inline-flex items-center gap-1 text-xs text-amber-700 dark:text-amber-400">
                      <TriangleAlert className="h-3 w-3" />
                      not proxied in DNS
                    </span>
                  )}
                </span>
                <span className="flex items-center gap-2">
                  {!h.matches && (
                    <Badge variant="outline" className="border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-400">
                      differs
                    </Badge>
                  )}
                  <EdgeBadge host={h} />
                </span>
              </li>
            )
          })}
        </ul>
      )}
    </div>
  )
}
