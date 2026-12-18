'use client'

import { useState } from 'react'
import { Tag, Plus, Pencil, Trash2, Search, BarChart3, ShieldCheck } from 'lucide-react'

import { Modal, ModalHeader, ModalTitle, ModalBody, ModalFooter } from '@/components/ui/modal'
import { Textarea } from '@/components/ui/textarea'
import { ComboboxCreatable } from '@/components/ui/combobox-creatable'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { useConfirm } from '@/components/confirm-dialog'
import { useDebounced } from '@/lib/use-debounced'
import {
  useKnownIps,
  useCreateKnownIp,
  useUpdateKnownIp,
  useDeleteKnownIp,
  useKnownIpGroups,
  type KnownIp,
} from '@/lib/queries/known-ips'
import { useIpActions } from '@/components/ip-actions-provider'
import { PageHeader } from '@/components/page-header'
import { LoadError } from '@/components/load-state'
import { Skeleton } from '@/components/ui/skeleton'
import { Tag as HeaderIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { IpAddress } from '@/components/ip-address'

const CATEGORIES = ['office', 'staff', 'vendor', 'monitoring', 'cdn', 'scanner', 'other']

const EMPTY = { ip_address: '', label: '', category: '', group_name: '', notes: '', trusted: false }

export default function KnownIpsPage() {
  const confirm = useConfirm()
  const [search, setSearch] = useState('')
  const debouncedSearch = useDebounced(search)
  const [showDialog, setShowDialog] = useState(false)
  const [editing, setEditing] = useState<KnownIp | null>(null)
  const [form, setForm] = useState(EMPTY)
  const [groupFilter, setGroupFilter] = useState('')
  const [lookupIp, setLookupIp] = useState('')
  const { showReport } = useIpActions()

  const { data, isPending, isError, refetch } = useKnownIps({
    search: debouncedSearch || undefined,
    group_name: groupFilter || undefined,
    limit: 500,
  })
  const { data: groups } = useKnownIpGroups()
  const create = useCreateKnownIp()
  const update = useUpdateKnownIp()
  const remove = useDeleteKnownIp()

  const items = data?.items ?? []

  const openCreate = () => {
    setEditing(null)
    setForm(EMPTY)
    setShowDialog(true)
  }

  const openEdit = (k: KnownIp) => {
    setEditing(k)
    setForm({
      ip_address: k.ip_address,
      label: k.label,
      category: k.category ?? '',
      group_name: k.group_name ?? '',
      notes: k.notes ?? '',
      trusted: k.trusted,
    })
    setShowDialog(true)
  }

  const save = async () => {
    const payload = {
      label: form.label.trim(),
      category: form.category || null,
      group_name: form.group_name.trim() || null,
      notes: form.notes.trim() || null,
      trusted: form.trusted,
    }
    if (editing) {
      await update.mutateAsync({ id: editing.id, ...payload })
    } else {
      await create.mutateAsync({ ip_address: form.ip_address.trim(), ...payload })
    }
    setShowDialog(false)
  }

  const handleDelete = async (k: KnownIp) => {
    if (!(await confirm({
      description: `Remove the label "${k.label}" from ${k.ip_address}?`,
      variant: 'destructive',
    }))) return
    await remove.mutateAsync(k.id)
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="Known IPs"
        description={
          <>
            Put a name to the addresses you recognise. Labels appear wherever that
            IP shows up across the app.
          </>
        }
        actions={
          <>
            <Button
              size="lg"
              onClick={openCreate}
            >
              <Plus className="h-4 w-4" />
              Label an IP
            </Button>
          </>
        }
      />

      {/* Look up any address, labelled or not */}
      <div className="rounded-xl border border-border bg-card p-4">
        <label className="block text-sm font-medium mb-2">Look up any IP</label>
        <div className="flex flex-wrap gap-2">
          <input
            value={lookupIp}
            onChange={(e) => setLookupIp(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && lookupIp.trim()) showReport(lookupIp.trim()) }}
            placeholder="e.g. 94.154.43.158"
            className="flex-1 min-w-[200px] px-3 py-2 rounded-lg border border-input bg-background text-sm font-mono"
          />
          <Button
            variant="outline"
            size="lg"
            onClick={() => lookupIp.trim() && showReport(lookupIp.trim())}
          >
            <Search className="h-4 w-4" />
            View traffic
          </Button>
        </div>
        <p className="text-xs text-muted-foreground mt-2">
          Works for any address — it does not need to be labelled first.
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search labels, addresses, groups or notes..."
            className="w-full pl-9 pr-3 py-2 rounded-lg border border-input bg-background text-sm"
          />
        </div>
        <Select
          value={groupFilter || '__all__'}
          onValueChange={(v) => setGroupFilter(v === '__all__' ? '' : v)}
        >
          <SelectTrigger className="w-full sm:w-[220px]" aria-label="Filter by group">
            <SelectValue placeholder="All groups" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All groups</SelectItem>
            {groups?.map((g) => (
              <SelectItem key={g.group_name} value={g.group_name}>
                {g.group_name} ({g.count})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      <div className="rounded-xl border border-border bg-card">
        <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-border">
                <th className="px-4 py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">Label</th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">IP Address</th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Group</th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">Category</th>
                <th className="px-4 py-3 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden lg:table-cell">Notes</th>
                <th className="px-4 py-3 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {isPending ? (
                Array.from({ length: 4 }, (_, i) => (
                  <tr key={i}>
                    <td colSpan={6} className="px-4 py-3"><Skeleton className="h-6" /></td>
                  </tr>
                ))
              ) : isError ? (
                <tr>
                  <td colSpan={6} className="p-4">
                    <LoadError what="known IPs" onRetry={() => refetch()} className="border-0" />
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-muted-foreground">
                    <Tag className="h-8 w-8 mx-auto mb-3 opacity-30" />
                    No labelled addresses yet.
                  </td>
                </tr>
              ) : (
                items.map((k) => (
                  <tr key={k.id} className="hover:bg-muted/50">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-medium">{k.label}</span>
                        {k.trusted && (
                          <ShieldCheck className="h-4 w-4 text-green-600 dark:text-green-400" aria-label="Recognised as benign" />
                        )}
                      </div>
                      {/* Phones: the IP sits under the label (its own column is hidden below md). */}
                      <div className="mt-1 md:hidden">
                        <IpAddress ip={k.ip_address} className="flex-wrap break-all" />
                      </div>
                    </td>
                    <td className="px-4 py-3 hidden md:table-cell">
                      <IpAddress ip={k.ip_address} />
                    </td>
                    <td className="px-4 py-3 hidden md:table-cell">
                      {k.group_name && (
                        <Button
                          variant="secondary"
                          size="xs"
                          onClick={() => setGroupFilter(k.group_name!)}
                          title={`Show only ${k.group_name}`}
                        >
                          {k.group_name}
                        </Button>
                      )}
                    </td>
                    <td className="px-4 py-3 hidden md:table-cell">
                      {k.category && (
                        <span className="text-xs px-2 py-0.5 rounded-full bg-muted text-muted-foreground">
                          {k.category}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-sm text-muted-foreground hidden lg:table-cell max-w-[280px] truncate" title={k.notes ?? ''}>
                      {k.notes}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-1">
                        <Button variant="ghost" size="icon-sm" onClick={() => showReport(k.ip_address)} title="View traffic" aria-label="View traffic">
                          <BarChart3 className="h-4 w-4" />
                        </Button>
                        <Button variant="ghost" size="icon-sm" onClick={() => openEdit(k)} title="Edit" aria-label="Edit">
                          <Pencil className="h-4 w-4" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          className="text-red-600 hover:text-red-600 dark:text-red-400"
                          onClick={() => handleDelete(k)}
                          title="Remove label"
                          aria-label="Remove label"
                        >
                          <Trash2 className="h-4 w-4" />
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal open={showDialog} onOpenChange={setShowDialog} size="lg">
        <ModalHeader>
          <ModalTitle>{editing ? 'Edit label' : 'Label an IP'}</ModalTitle>
        </ModalHeader>
        <ModalBody className="space-y-4">
          <div>
            <label className="block text-sm font-medium mb-1">IP Address</label>
            <input
              value={form.ip_address}
              onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
              disabled={Boolean(editing)}
              placeholder="203.0.113.10"
              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm font-mono disabled:opacity-60"
            />
            {editing && (
              <p className="text-xs text-muted-foreground mt-1">
                The address is the identity of the record — delete and re-add to change it.
              </p>
            )}
          </div>
          <div>
            <label className="block text-sm font-medium mb-1">Label</label>
            <input
              value={form.label}
              onChange={(e) => setForm({ ...form, label: e.target.value })}
              placeholder="Head office"
              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
            />
          </div>
          <div>
            <label className="block text-sm font-medium mb-1">Group</label>
            <ComboboxCreatable
              value={form.group_name}
              onChange={(v) => setForm({ ...form, group_name: v })}
              options={(groups ?? []).map((g) => ({ value: g.group_name, hint: String(g.count) }))}
              placeholder="No group"
              searchPlaceholder="Search or type a new group…"
            />
            <p className="text-xs text-muted-foreground mt-1">
              Ties related addresses together — a service published across many
              ranges reads as one thing instead of dozens of unrelated rows.
            </p>
          </div>
          <div>
            <label className="block text-sm font-medium mb-1">Category</label>
            <Select
              value={form.category || '__none__'}
              onValueChange={(v) => setForm({ ...form, category: v === '__none__' ? '' : v })}
            >
              <SelectTrigger><SelectValue placeholder="None" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">None</SelectItem>
                {CATEGORIES.map((c) => <SelectItem key={c} value={c}>{c}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
          <div>
            <label className="block text-sm font-medium mb-1">Notes</label>
            <Textarea
              value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
              rows={3}
              className="w-full rounded-lg bg-background"
              placeholder="Anything worth remembering about this address"
            />
          </div>
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={form.trusted}
              onChange={(e) => setForm({ ...form, trusted: e.target.checked })}
              className="h-4 w-4 rounded border-input mt-0.5"
            />
            <span className="text-sm">
              Recognised as benign
              <span className="block text-xs text-muted-foreground">
                Display only. This does not exempt the address from the WAF or rate
                limits — that is the separate trusted-IP list under Access Control.
              </span>
            </span>
          </label>
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" size="lg" onClick={() => setShowDialog(false)}
           >
            Cancel
          </Button>
          <Button
            size="lg"
            onClick={save}
            disabled={!form.label.trim() || (!editing && !form.ip_address.trim())}
          >
            {editing ? 'Save' : 'Add'}
          </Button>
        </ModalFooter>
      </Modal>

    </div>
  )
}
