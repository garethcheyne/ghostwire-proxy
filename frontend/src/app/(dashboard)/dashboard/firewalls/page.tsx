'use client'

import { useState } from 'react'
import { Modal, ModalBody } from '@/components/ui/modal'
import { usePageData } from '@/lib/use-page-data'
import { toastSuccess, toastError, toastInfo } from '@/lib/toast'
import {
  Flame,
  Plus,
  MoreHorizontal,
  Trash2,
  Pencil,
  Loader2,
  RefreshCw,
  Zap,
  CheckCircle,
  XCircle,
  ShieldBan,
} from 'lucide-react'
import api from '@/lib/api'
import { useConfirm } from '@/components/confirm-dialog'
import { IpAddress } from '@/components/ip-address'
import { PageHeader } from '@/components/page-header'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { Flame as HeaderIcon } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Button } from '@/components/ui/button'
import { ProbeSettings, type ProbeSettingsValue } from '@/components/firewalls/probe-settings'

interface FirewallConnector {
  id: string
  name: string
  connector_type: string
  host: string
  port: number | null
  username: string | null
  site_id: string | null
  address_list_name: string | null
  enabled: boolean
  probe_block: boolean
  probe_paths: string | null
  learn_edge_blocks: boolean
  edge_events_since: string | null
  last_sync_at: string | null
  created_at: string
}

/** What a save that changed a Cloudflare firewall's probe settings did to its rule. */
interface RuleResult {
  success: boolean
  message?: string
  error?: string
}

const DEFAULT_PROBES: ProbeSettingsValue = { probe_block: true, probe_paths: '', learn_edge_blocks: true }

interface BlocklistEntry {
  id: string
  threat_actor_id: string | null
  ip_address: string
  connector_id: string | null
  pushed_at: string | null
  expires_at: string | null
  status: string
  error_message: string | null
  firewalls?: {
    connector_id: string | null
    connector_name: string | null
    connector_type: string | null
    status: string
    pushed_at: string | null
    error_message: string | null
  }[]
}

const banStatusClass = (status: string) =>
  status === 'pushed' ? 'bg-green-500/10 text-green-600 dark:text-green-400' :
  status === 'pending' ? 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400' :
  'bg-slate-500/10 text-muted-foreground'

const typeLabels: Record<string, string> = {
  routeros: 'MikroTik RouterOS',
  unifi: 'Ubiquiti UniFi',
  pfsense: 'pfSense (untested)',
  opnsense: 'OPNsense (untested)',
  cloudflare: 'Cloudflare',
}

const typeColors: Record<string, string> = {
  routeros: 'bg-blue-500/10 text-blue-600 dark:text-blue-400',
  unifi: 'bg-cyan-500/10 text-brand',
  pfsense: 'bg-orange-500/10 text-orange-700 dark:text-orange-400',
  opnsense: 'bg-purple-500/10 text-brand-2',
  cloudflare: 'bg-amber-500/10 text-amber-700 dark:text-amber-400',
}

export default function FirewallsPage() {
  const confirm = useConfirm()
  const [activeTab, setActiveTab] = useState<'connectors' | 'blocklist'>('connectors')
  const [connectors, setConnectors] = useState<FirewallConnector[]>([])
  const [blocklist, setBlocklist] = useState<BlocklistEntry[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [showCreateDialog, setShowCreateDialog] = useState(false)
  const [editingConnector, setEditingConnector] = useState<FirewallConnector | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [testResults, setTestResults] = useState<Record<string, { success: boolean; message: string }>>({})
  const [blockTestResults, setBlockTestResults] = useState<Record<string, { success: boolean; message: string }>>({})
  const [syncingId, setSyncingId] = useState<string | null>(null)
  const [findingsDialog, setFindingsDialog] = useState<{
    connectorName: string
    success: boolean
    info?: string
    error?: string
    findings: { item: string; status: string; detail: string }[]
  } | null>(null)

  // Form state
  const [formName, setFormName] = useState('')
  const [formType, setFormType] = useState('unifi')
  const [formHost, setFormHost] = useState('')
  const [formPort, setFormPort] = useState('')
  const [formUsername, setFormUsername] = useState('')
  const [formPassword, setFormPassword] = useState('')
  const [formApiKey, setFormApiKey] = useState('')
  const [formSiteId, setFormSiteId] = useState('')
  const [formAddressList, setFormAddressList] = useState('Ghostwire Block')
  const [formEnabled, setFormEnabled] = useState(true)
  const [formProbes, setFormProbes] = useState<ProbeSettingsValue>(DEFAULT_PROBES)

  const fetchData = async () => {
    setIsLoading(true)
    setLoadError(false)
    try {
      if (activeTab === 'connectors') {
        const res = await api.get('/api/firewalls')
        setConnectors(res.data)
      } else {
        const res = await api.get('/api/firewalls/blocklist/all')
        setBlocklist(res.data)
      }
    } catch (error) {
      console.error('Failed to fetch firewall data:', error)
      setLoadError(true)
    } finally {
      setIsLoading(false)
    }
  }

  usePageData(() => { fetchData() }, [activeTab])

  const resetForm = () => {
    setFormName('')
    setFormType('unifi')
    setFormHost('')
    setFormPort('')
    setFormUsername('')
    setFormPassword('')
    setFormApiKey('')
    setFormSiteId('')
    setFormAddressList('Ghostwire Block')
    setFormEnabled(true)
    setFormProbes(DEFAULT_PROBES)
    setError('')
  }

  const handleCreate = () => {
    resetForm()
    setEditingConnector(null)
    setShowCreateDialog(true)
  }

  const handleEdit = (connector: FirewallConnector) => {
    setFormName(connector.name)
    setFormType(connector.connector_type)
    setFormHost(connector.host)
    setFormPort(connector.port?.toString() || '')
    setFormUsername(connector.username || '')
    setFormPassword('')
    setFormApiKey('')
    setFormSiteId(connector.site_id || '')
    setFormAddressList(connector.address_list_name || 'Ghostwire Block')
    setFormEnabled(connector.enabled)
    setFormProbes({
      probe_block: connector.probe_block,
      probe_paths: connector.probe_paths ?? '',
      learn_edge_blocks: connector.learn_edge_blocks,
    })
    setEditingConnector(connector)
    setShowCreateDialog(true)
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setIsSubmitting(true)

    try {
      const data: Record<string, unknown> = {
        name: formName,
        connector_type: formType,
        host: formHost,
        port: formPort ? parseInt(formPort) : null,
        username: formUsername || null,
        site_id: formSiteId || null,
        address_list_name: formAddressList || null,
        enabled: formEnabled,
      }
      if (formPassword) data.password = formPassword
      if (formApiKey) data.api_key = formApiKey
      if (formType === 'cloudflare') {
        data.probe_block = formProbes.probe_block
        data.probe_paths = formProbes.probe_paths.trim() || null
        data.learn_edge_blocks = formProbes.learn_edge_blocks
      }

      const res = editingConnector
        ? await api.put(`/api/firewalls/${editingConnector.id}`, data)
        : await api.post('/api/firewalls', data)

      setShowCreateDialog(false)
      fetchData()
      const rule: RuleResult | null = res.data?.rule_result ?? null
      if (rule && !rule.success) {
        toastError(`Saved, but the Cloudflare rule wasn't updated: ${rule.error ?? 'unknown error'}`)
      } else {
        toastSuccess(
          (editingConnector ? 'Connector updated' : 'Connector created') + (rule ? '; Cloudflare rule updated' : ''),
        )
      }
    } catch (err: any) {
      const detail = err.response?.data?.detail
      setError(
        Array.isArray(detail)
          ? detail.map((d: { msg?: string }) => d.msg?.replace(/^Value error, /, '')).filter(Boolean).join('; ')
          : detail || 'Failed to save connector',
      )
      toastError('Failed to save connector')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDelete = async (connector: FirewallConnector) => {
    if (!(await confirm({ description: `Delete connector "${connector.name}"?`, variant: 'destructive' }))) return
    try {
      await api.delete(`/api/firewalls/${connector.id}`)
      fetchData()
      toastSuccess('Connector deleted')
    } catch (error) {
      console.error('Failed to delete connector:', error)
      toastError('Failed to delete connector')
    }
  }

  const handleTest = async (connector: FirewallConnector) => {
    try {
      const res = await api.post(`/api/firewalls/${connector.id}/test`)
      const data = res.data
      setTestResults({ ...testResults, [connector.id]: data })
      if (data.findings && data.findings.length > 0) {
        setFindingsDialog({
          connectorName: connector.name,
          success: data.success,
          info: data.info,
          error: data.error,
          findings: data.findings,
        })
      }
      if (data.success) {
        toastSuccess('Connection successful')
      } else {
        toastError(data.error || 'Connection failed')
      }
    } catch (err: any) {
      setTestResults({
        ...testResults,
        [connector.id]: { success: false, message: err.response?.data?.detail || 'Connection failed' },
      })
      toastError('Connection failed')
    }
  }

  const handleTestBlock = async (connector: FirewallConnector) => {
    setBlockTestResults({ ...blockTestResults, [connector.id]: { success: false, message: 'Testing...' } })
    try {
      const res = await api.post(`/api/firewalls/${connector.id}/test-block`)
      setBlockTestResults({ ...blockTestResults, [connector.id]: res.data })
    } catch (err: any) {
      setBlockTestResults({
        ...blockTestResults,
        [connector.id]: { success: false, message: err.response?.data?.detail || 'Block test failed' },
      })
    }
  }

  const handleSync = async (connector: FirewallConnector) => {
    setSyncingId(connector.id)
    try {
      const res = await api.post(`/api/firewalls/${connector.id}/sync`)
      fetchData()
      const { pushed = 0, errors = 0, skipped = 0 } = res.data ?? {}
      const extra = [errors && `${errors} failed`, skipped && `${skipped} LAN address(es) skipped`].filter(Boolean)
      toastSuccess(`Blocklist synced: ${pushed} pushed${extra.length ? ` (${extra.join(', ')})` : ''}`)
    } catch (error) {
      console.error('Failed to sync:', error)
      toastError('Failed to sync blocklist')
    } finally {
      setSyncingId(null)
    }
  }

  const handleDeduplicate = async () => {
    try {
      const res = await api.post('/api/firewalls/blocklist/deduplicate')
      const { removed, duplicate_ips } = res.data
      if (removed > 0) {
        toastSuccess(`Removed ${removed} duplicate entries across ${duplicate_ips} IPs`)
        fetchData()
      } else {
        toastInfo('No duplicates found')
      }
    } catch (error) {
      toastError('Failed to deduplicate')
    }
  }

  const formatDate = (d: string | null) => {
    if (!d) return 'Never'
    try { return new Date(d).toLocaleString() } catch { return d }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="Firewall Integration"
        description="Push blocked IPs to your network firewalls"
        actions={
          <>
            {activeTab === 'connectors' && (
              <Button
                size="lg"
                onClick={handleCreate}
              >
                <Plus className="h-4 w-4" />
                Add Connector
              </Button>
            )}
            {activeTab === 'blocklist' && blocklist.length > 0 && (
              <Button
                variant="outline"
                size="lg"
                onClick={handleDeduplicate}
              >
                <Trash2 className="h-4 w-4" />
                Remove Duplicates
              </Button>
            )}
          </>
        }
      />

      {/* Tabs */}
      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as typeof activeTab)}>
        <TabsList>
          {(['connectors', 'blocklist'] as const).map((tab) => (
            <TabsTrigger key={tab} value={tab} className="capitalize">
              {tab}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      {isLoading ? (
        <ContentSkeleton rows={4} />
      ) : loadError ? (
        <LoadError what={activeTab === 'connectors' ? 'firewall connectors' : 'the firewall blocklist'} onRetry={fetchData} />
      ) : activeTab === 'connectors' ? (
        <div className="space-y-3">
          {connectors.length === 0 ? (
            <div className="rounded-xl border border-border bg-card p-12 text-center">
              <Flame className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
              <p className="text-muted-foreground">No firewall connectors configured</p>
              <p className="text-sm text-muted-foreground mt-1">
                Add your UniFi firewall to get started
              </p>
            </div>
          ) : (
            connectors.map((connector) => (
              <div key={connector.id} className="rounded-xl border border-border bg-card p-4">
                {/* Wraps: on a phone the test results and buttons drop below the name instead of
                    squeezing it to a sliver. */}
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 flex-1 basis-56 min-w-0">
                    <div className={`shrink-0 h-3 w-3 rounded-full ${connector.enabled ? 'bg-green-500' : 'bg-slate-500'}`} />
                    <div className="min-w-0 break-words">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="font-semibold">{connector.name}</h3>
                        <span className={`text-xs px-2 py-0.5 rounded-full ${typeColors[connector.connector_type] || 'bg-muted'}`}>
                          {typeLabels[connector.connector_type] || connector.connector_type}
                        </span>
                      </div>
                      <p className="text-sm text-muted-foreground mt-0.5" data-private="address">
                        {connector.host}{connector.port ? `:${connector.port}` : ''}
                        {connector.address_list_name && connector.connector_type === 'unifi'
                          ? ` • Lists: ${connector.address_list_name.replace(/ IPv[46]$/, '')} IPv4 / IPv6`
                          : connector.address_list_name ? ` • List: ${connector.address_list_name}` : ''}
                      </p>
                      <p className="text-xs text-muted-foreground">
                        Last sync: {formatDate(connector.last_sync_at)}
                        {connector.connector_type === 'cloudflare' && (
                          connector.probe_block
                            ? ` • Scanner probes blocked${connector.learn_edge_blocks ? ' and banned' : ''}`
                            : ' • Scanner probes not blocked'
                        )}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center justify-end gap-2 min-w-0">
                    {/* Connection test result */}
                    {testResults[connector.id] && (
                      <span className={`text-xs flex items-center gap-1 ${testResults[connector.id].success ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                        {testResults[connector.id].success ? <CheckCircle className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                        {testResults[connector.id].success ? 'Connected' : 'Failed'}
                      </span>
                    )}
                    {/* Block test result */}
                    {blockTestResults[connector.id] && (
                      <span className={`text-xs flex items-center gap-1 ${blockTestResults[connector.id].success ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                        {blockTestResults[connector.id].success ? <CheckCircle className="h-3.5 w-3.5" /> : <XCircle className="h-3.5 w-3.5" />}
                        {blockTestResults[connector.id].success ? 'Block OK' : blockTestResults[connector.id].message}
                      </span>
                    )}
                    <Button
                      variant="outline"
                      size="icon-sm"
                      onClick={() => handleTest(connector)}
                      title="Test Connection"
                      aria-label="Test connection"
                    >
                      <Zap />
                    </Button>
                    <Button
                      variant="outline"
                      size="icon-sm"
                      onClick={() => handleTestBlock(connector)}
                      title="Test Block (adds and removes test IP)"
                      aria-label="Test block"
                    >
                      <ShieldBan />
                    </Button>
                    <Button
                      variant="outline"
                      size="icon-sm"
                      onClick={() => handleSync(connector)}
                      disabled={syncingId === connector.id}
                      title="Sync Blocklist"
                      aria-label="Sync blocklist"
                    >
                      <RefreshCw className={syncingId === connector.id ? 'animate-spin' : undefined} />
                    </Button>

                    <div onClick={(e) => e.stopPropagation()}>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon" aria-label="Actions">
                            <MoreHorizontal className="h-4 w-4" />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-40">
                          <DropdownMenuItem
                            onSelect={() => handleEdit(connector)}
                            className="gap-2"
                          >
                            <Pencil className="h-4 w-4" />
                            Edit
                          </DropdownMenuItem>
                          <DropdownMenuItem
                            onSelect={() => handleDelete(connector)}
                            className="gap-2 text-red-600 dark:text-red-400 focus:text-red-500"
                          >
                            <Trash2 className="h-4 w-4" />
                            Delete
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>
      ) : (
        <div className="space-y-2">
          {blocklist.length === 0 ? (
            <div className="rounded-xl border border-border bg-card p-12 text-center">
              <Flame className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
              <p className="text-muted-foreground">No IPs in the firewall blocklist</p>
            </div>
          ) : (
            blocklist.map((entry) => (
              <div key={entry.ip_address} className="rounded-xl border border-border bg-card p-4 flex items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-2">
                  <IpAddress ip={entry.ip_address} />
                  {entry.firewalls && entry.firewalls.length > 0 ? (
                    entry.firewalls.map((fw) => (
                      <span
                        key={fw.connector_id ?? 'none'}
                        className={`text-xs px-2 py-0.5 rounded-full ${banStatusClass(fw.status)}`}
                        title={[
                          fw.connector_type ? typeLabels[fw.connector_type] ?? fw.connector_type : 'No firewall',
                          fw.pushed_at ? `pushed ${formatDate(fw.pushed_at)}` : fw.status,
                          fw.error_message,
                        ].filter(Boolean).join(' · ')}
                      >
                        {fw.connector_name ?? 'unassigned'}: {fw.status}
                      </span>
                    ))
                  ) : (
                    <span className={`text-xs px-2 py-0.5 rounded-full ${banStatusClass(entry.status)}`}>
                      {entry.status}
                    </span>
                  )}
                </div>
                <div className="text-xs text-muted-foreground">
                  {entry.pushed_at ? `Pushed: ${formatDate(entry.pushed_at)}` : 'Pending'}
                  {entry.error_message && <span className="text-red-600 dark:text-red-400 ml-2">{entry.error_message}</span>}
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {/* Test Findings Dialog */}
      <Modal
        open={findingsDialog !== null}
        onOpenChange={(open) => { if (!open) setFindingsDialog(null) }}
        size="lg"
        srTitle="Firewalls — Test results"
      >
        {findingsDialog && (
          <ModalBody className="p-0">
            <div className="border-b border-border p-6 flex items-center justify-between">
              <h2 className="text-xl font-semibold">
                Test Results — {findingsDialog.connectorName}
              </h2>
              <span className={`text-xs px-2 py-1 rounded-full ${findingsDialog.success ? 'bg-green-500/10 text-green-600 dark:text-green-400' : 'bg-red-500/10 text-red-600 dark:text-red-400'}`}>
                {findingsDialog.success ? 'Passed' : 'Issues Found'}
              </span>
            </div>
            <div className="p-6 space-y-3">
              {findingsDialog.info && (
                <p className="text-sm text-muted-foreground">{findingsDialog.info}</p>
              )}
              {findingsDialog.error && (
                <p className="text-sm text-red-600 dark:text-red-400">{findingsDialog.error}</p>
              )}
              <div className="space-y-2">
                {findingsDialog.findings.map((f, i) => (
                  <div key={i} className="flex items-start gap-3 rounded-lg border border-border p-3">
                    <div className="shrink-0 mt-0.5">
                      {f.status === 'ok' ? (
                        <CheckCircle className="h-4 w-4 text-green-600 dark:text-green-400" />
                      ) : f.status === 'missing' ? (
                        <XCircle className="h-4 w-4 text-yellow-700 dark:text-yellow-400" />
                      ) : f.status === 'warning' ? (
                        <XCircle className="h-4 w-4 text-yellow-700 dark:text-yellow-400" />
                      ) : (
                        <XCircle className="h-4 w-4 text-red-600 dark:text-red-400" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{f.item}</p>
                      <p className="text-xs text-muted-foreground">{f.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div className="border-t border-border p-4 flex justify-end">
              <Button
                size="lg"
                onClick={() => setFindingsDialog(null)}
              >
                Close
              </Button>
            </div>
          </ModalBody>
        )}
      </Modal>

      {/* Create/Edit Dialog */}
      <Modal
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        size="lg"
        srTitle="Firewalls — Create"
      >
        <ModalBody className="p-0">
            <div className="border-b border-border p-6">
              <h2 className="text-xl font-semibold">
                {editingConnector ? 'Edit Connector' : 'Add Firewall Connector'}
              </h2>
            </div>

            <form onSubmit={handleSubmit} className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium mb-2">Name</label>
                <input
                  type="text"
                  value={formName}
                  onChange={(e) => setFormName(e.target.value)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                  placeholder="Main Router"
                  required
                />
              </div>

              <div>
                <label className="block text-sm font-medium mb-2">Type</label>
                <select
                  value={formType}
                  onChange={(e) => {
                    const type = e.target.value
                    setFormType(type)
                    if (type === 'cloudflare') {
                      setFormHost('api.cloudflare.com')
                      if (formAddressList === 'Ghostwire Block') setFormAddressList('ghostwire_block')
                    } else if (formHost === 'api.cloudflare.com') {
                      setFormHost('')
                      if (formAddressList === 'ghostwire_block') setFormAddressList('Ghostwire Block')
                    }
                  }}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                >
                  <option value="unifi">Ubiquiti UniFi</option>
                  <option value="routeros">MikroTik RouterOS (untested)</option>
                  <option value="pfsense">pfSense (untested)</option>
                  <option value="opnsense">OPNsense (untested)</option>
                  <option value="cloudflare">Cloudflare</option>
                </select>
              </div>

              {formType !== 'cloudflare' && <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium mb-2">Host</label>
                  <input
                    type="text"
                    value={formHost}
                    onChange={(e) => setFormHost(e.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                    placeholder="192.168.1.1"
                    required
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium mb-2">Port</label>
                  <input
                    type="number"
                    value={formPort}
                    onChange={(e) => setFormPort(e.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                    placeholder={
                      formType === 'routeros' ? '8728' :
                      formType === 'unifi' ? '443' :
                      formType === 'pfsense' ? '443' :
                      formType === 'opnsense' ? '443' : '443'
                    }
                  />
                </div>
              </div>}

              {/* Cloudflare: an account IP list blocked by a WAF custom rule in each zone */}
              {formType === 'cloudflare' && (
                <div>
                  <label className="block text-sm font-medium mb-2">API Token (optional)</label>
                  <input
                    type="password"
                    value={formApiKey}
                    onChange={(e) => setFormApiKey(e.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                    placeholder={editingConnector ? '(unchanged)' : 'Leave empty to use the Cloudflare DNS provider token'}
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    Needs Zone → Zone WAF → Edit and Account → Account Filter Lists → Edit, besides Zone Read;
                    and Zone → Analytics → Read to ban the scanners it blocks
                  </p>
                </div>
              )}

              {/* RouterOS uses username/password */}
              {formType === 'routeros' && (
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-sm font-medium mb-2">Username</label>
                    <input
                      type="text"
                      value={formUsername}
                      onChange={(e) => setFormUsername(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder="admin"
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-2">Password</label>
                    <input
                      type="password"
                      value={formPassword}
                      onChange={(e) => setFormPassword(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder={editingConnector ? '(unchanged)' : ''}
                    />
                  </div>
                </div>
              )}

              {/* UniFi uses API Key */}
              {formType === 'unifi' && (
                <div className="space-y-4">
                  <div>
                    <label className="block text-sm font-medium mb-2">API Key</label>
                    <input
                      type="password"
                      value={formApiKey}
                      onChange={(e) => setFormApiKey(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder={editingConnector ? '(unchanged)' : ''}
                    />
                    <p className="text-xs text-muted-foreground mt-1">
                      Create at Settings → Admins & Users → API Keys
                    </p>
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-2">Site ID (optional)</label>
                    <input
                      type="text"
                      value={formSiteId}
                      onChange={(e) => setFormSiteId(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder="Leave empty to use default site"
                    />
                  </div>
                </div>
              )}

              {/* pfSense uses API Key */}
              {formType === 'pfsense' && (
                <div>
                  <label className="block text-sm font-medium mb-2">API Key</label>
                  <input
                    type="password"
                    value={formApiKey}
                    onChange={(e) => setFormApiKey(e.target.value)}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                    placeholder={editingConnector ? '(unchanged)' : ''}
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    Requires pfSense-API package installed
                  </p>
                </div>
              )}

              {/* OPNsense uses API Key + Secret */}
              {formType === 'opnsense' && (
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-sm font-medium mb-2">API Key</label>
                    <input
                      type="password"
                      value={formApiKey}
                      onChange={(e) => setFormApiKey(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder={editingConnector ? '(unchanged)' : ''}
                    />
                  </div>
                  <div>
                    <label className="block text-sm font-medium mb-2">API Secret</label>
                    <input
                      type="password"
                      value={formPassword}
                      onChange={(e) => setFormPassword(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder={editingConnector ? '(unchanged)' : ''}
                    />
                  </div>
                </div>
              )}

              {/* Address list / Firewall group */}
              <div>
                <label className="block text-sm font-medium mb-2">
                  {formType === 'routeros' ? 'Address List Name' :
                   formType === 'unifi' ? 'Address List Base Name' :
                   formType === 'cloudflare' ? 'IP List Name' : 'Alias Name'}
                </label>
                <input
                  type="text"
                  value={formAddressList}
                  onChange={(e) => setFormAddressList(e.target.value)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                  placeholder={formType === 'unifi' ? 'Ghostwire Block' : formType === 'cloudflare' ? 'ghostwire_block' : 'ghostwire-blocked'}
                />
                <p className="text-xs text-muted-foreground mt-1">
                  {formType === 'routeros' && 'Address list in IP → Firewall → Address Lists'}
                  {formType === 'unifi' && 'Base name — two lists and two policies are created automatically:'}
                  {formType === 'pfsense' && 'Firewall alias name for blocked IPs'}
                  {formType === 'opnsense' && 'Firewall alias name for blocked IPs'}
                  {formType === 'cloudflare' && 'Account IP list (lowercase letters, numbers and _). In every zone, the custom rule "Ghostwire Block" blocks it: created if there is room, or an existing rule with that name gets the list added. IPv6 is banned as its /64.'}
                </p>
                {formType === 'unifi' && formAddressList && (
                  <div className="mt-2 rounded-lg border border-border bg-muted/50 p-3 space-y-1 text-xs text-muted-foreground">
                    <p className="font-medium text-foreground text-xs mb-1">Will create on UniFi:</p>
                    <p>IPv4 Address List: <span className="font-mono text-foreground">{formAddressList.replace(/ IPv[46]$/, '')} IPv4</span></p>
                    <p>IPv6 Address List: <span className="font-mono text-foreground">{formAddressList.replace(/ IPv[46]$/, '')} IPv6</span></p>
                    <p>IPv4 Drop Policy: <span className="font-mono text-foreground">Ghostwire Drop IPv4</span></p>
                    <p>IPv6 Drop Policy: <span className="font-mono text-foreground">Ghostwire Drop IPv6</span></p>
                  </div>
                )}
              </div>

              {formType === 'cloudflare' && <ProbeSettings value={formProbes} onChange={setFormProbes} />}

              <div className="flex items-center gap-2">
                <input
                  type="checkbox"
                  id="enabled"
                  checked={formEnabled}
                  onChange={(e) => setFormEnabled(e.target.checked)}
                  className="h-4 w-4"
                />
                <label htmlFor="enabled" className="text-sm">Enabled</label>
              </div>

              {error && (
                <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/20 text-destructive text-sm">
                  {error}
                </div>
              )}

              <div className="flex justify-end gap-3 pt-4 border-t border-border">
                <Button
                  variant="outline"
                  size="lg"
                  type="button"
                  onClick={() => setShowCreateDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  type="submit"
                  disabled={isSubmitting}
                >
                  {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
                  {editingConnector ? 'Save Changes' : 'Add Connector'}
                </Button>
              </div>
            </form>
        </ModalBody>
      </Modal>
    </div>
  )
}
