'use client'

import { Fragment, useState } from 'react'
import { Modal, ModalBody } from '@/components/ui/modal'
import { usePageData } from '@/lib/use-page-data'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  Cloud,
  Plus,
  MoreHorizontal,
  Trash2,
  Pencil,
  Loader2,
  RefreshCw,
  Globe,
  CheckCircle,
  AlertTriangle,
  Link2,
  ExternalLink,
  Settings,
} from 'lucide-react'
import api from '@/lib/api'
import { useConfirm } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page-header'
import { Cloud as HeaderIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { ContentSkeleton, LoadError } from '@/components/load-state'

interface DnsProvider {
  id: string
  name: string
  provider_type: 'cloudflare' | 'godaddy' | 'route53'
  enabled: boolean
  zones: DnsZone[]
}

interface DnsZone {
  id: string
  zone_id: string
  domain: string
  status: string
  records_count: number
}

interface DnsRecord {
  id: string
  type: 'A' | 'AAAA' | 'CNAME' | 'TXT' | 'MX' | 'NS'
  name: string
  content: string
  ttl: number
  proxied: boolean
  linked_proxy_host_id: string | null
}

export default function DnsPage() {
  const confirm = useConfirm()
  const [providers, setProviders] = useState<DnsProvider[]>([])
  const [selectedProvider, setSelectedProvider] = useState<DnsProvider | null>(null)
  const [selectedZone, setSelectedZone] = useState<DnsZone | null>(null)
  const [records, setRecords] = useState<DnsRecord[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [isLoadingRecords, setIsLoadingRecords] = useState(false)
  const [isSyncing, setIsSyncing] = useState(false)

  // Dialogs
  const [showProviderDialog, setShowProviderDialog] = useState(false)
  const [showRecordDialog, setShowRecordDialog] = useState(false)
  const [editingRecord, setEditingRecord] = useState<DnsRecord | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState('')

  // Provider form
  const [providerName, setProviderName] = useState('')
  const [providerType, setProviderType] = useState<'cloudflare' | 'godaddy'>('cloudflare')
  const [apiKey, setApiKey] = useState('')
  const [apiEmail, setApiEmail] = useState('')

  // Record form
  const [recordType, setRecordType] = useState<'A' | 'AAAA' | 'CNAME' | 'TXT' | 'MX'>('A')
  const [recordName, setRecordName] = useState('')
  const [recordContent, setRecordContent] = useState('')
  const [recordTtl, setRecordTtl] = useState(3600)
  const [recordProxied, setRecordProxied] = useState(true)

  const fetchRecords = async (zoneId: string) => {
    setIsLoadingRecords(true)
    try {
      const response = await api.get(`/api/dns/zones/${zoneId}/records`)
      setRecords(response.data)
    } catch (error) {
      console.error('Failed to fetch records:', error)
    } finally {
      setIsLoadingRecords(false)
    }
  }

  const fetchProviders = async () => {
    try {
      const response = await api.get('/api/dns/providers')
      setLoadError(false)
      setProviders(response.data)
      if (response.data.length > 0 && !selectedProvider) {
        setSelectedProvider(response.data[0])
        if (response.data[0].zones.length > 0) {
          setSelectedZone(response.data[0].zones[0])
          fetchRecords(response.data[0].zones[0].zone_id)
        }
      }
    } catch (error) {
      console.error('Failed to fetch providers:', error)
      setLoadError(true)
    } finally {
      setIsLoading(false)
    }
  }

  usePageData(() => { fetchProviders() })

  const handleSelectZone = (zone: DnsZone) => {
    setSelectedZone(zone)
    fetchRecords(zone.zone_id)
  }

  const handleSyncZones = async () => {
    if (!selectedProvider) return
    setIsSyncing(true)
    try {
      await api.post(`/api/dns/providers/${selectedProvider.id}/sync`)
      fetchProviders()
      toastSuccess('DNS zones synced')
    } catch (error) {
      console.error('Failed to sync zones:', error)
      toastError('Failed to sync zones')
    } finally {
      setIsSyncing(false)
    }
  }

  const resetProviderForm = () => {
    setProviderName('')
    setProviderType('cloudflare')
    setApiKey('')
    setApiEmail('')
    setError('')
  }

  const resetRecordForm = () => {
    setRecordType('A')
    setRecordName('')
    setRecordContent('')
    setRecordTtl(3600)
    setRecordProxied(true)
    setError('')
  }

  const handleSubmitProvider = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setIsSubmitting(true)

    try {
      await api.post('/api/dns/providers', {
        name: providerName,
        provider_type: providerType,
        api_key: apiKey,
        api_email: apiEmail,
      })

      setShowProviderDialog(false)
      fetchProviders()
      toastSuccess('DNS provider added')
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add provider')
      toastError('Failed to add provider')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleCreateRecord = () => {
    resetRecordForm()
    setEditingRecord(null)
    setShowRecordDialog(true)
  }

  const handleEditRecord = (record: DnsRecord) => {
    setRecordType(record.type as any)
    setRecordName(record.name.replace(`.${selectedZone?.domain}`, ''))
    setRecordContent(record.content)
    setRecordTtl(record.ttl)
    setRecordProxied(record.proxied)
    setEditingRecord(record)
    setShowRecordDialog(true)
  }

  const handleSubmitRecord = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedZone) return
    setError('')
    setIsSubmitting(true)

    try {
      const data = {
        type: recordType,
        name: recordName,
        content: recordContent,
        ttl: recordTtl,
        proxied: recordProxied,
      }

      if (editingRecord) {
        await api.put(`/api/dns/zones/${selectedZone.zone_id}/records/${editingRecord.id}`, data)
      } else {
        await api.post(`/api/dns/zones/${selectedZone.zone_id}/records`, data)
      }

      setShowRecordDialog(false)
      fetchRecords(selectedZone.zone_id)
      toastSuccess(editingRecord ? 'DNS record updated' : 'DNS record created')
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to save record')
      toastError('Failed to save record')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDeleteRecord = async (record: DnsRecord) => {
    if (!selectedZone) return
    if (!(await confirm({ description: `Are you sure you want to delete this ${record.type} record?`, variant: 'destructive' }))) return

    try {
      await api.delete(`/api/dns/zones/${selectedZone.zone_id}/records/${record.id}`)
      fetchRecords(selectedZone.zone_id)
      toastSuccess('DNS record deleted')
    } catch (error) {
      console.error('Failed to delete record:', error)
      toastError('Failed to delete record')
    }
  }

  const getRecordTypeColor = (type: string) => {
    switch (type) {
      case 'A':
        return 'bg-blue-500/10 text-blue-600 dark:text-blue-400'
      case 'AAAA':
        return 'bg-purple-500/10 text-brand-2'
      case 'CNAME':
        return 'bg-green-500/10 text-green-600 dark:text-green-400'
      case 'TXT':
        return 'bg-yellow-500/10 text-yellow-700 dark:text-yellow-400'
      case 'MX':
        return 'bg-orange-500/10 text-orange-700 dark:text-orange-400'
      default:
        return 'bg-gray-500/10 text-gray-500'
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="DNS Management"
        description="Manage DNS records with Cloudflare integration"
        actions={
          <>
            <Button
              size="lg"
              onClick={() => {
                resetProviderForm()
                setShowProviderDialog(true)
              }}
            >
              <Plus className="h-4 w-4" />
              Add DNS Provider
            </Button>
          </>
        }
      />

      {isLoading ? (
        <ContentSkeleton rows={4} />
      ) : loadError && providers.length === 0 ? (
        <LoadError
          what="DNS providers"
          onRetry={() => {
            setIsLoading(true)
            fetchProviders()
          }}
        />
      ) : providers.length === 0 ? (
        <div className="rounded-xl border border-border bg-card p-12 text-center">
          <Cloud className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
          <p className="text-muted-foreground">No DNS providers configured</p>
          <p className="text-sm text-muted-foreground mt-1">
            Add a Cloudflare account to manage your DNS records
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-4">
          {/* Zones Sidebar */}
          <div className="lg:col-span-1 space-y-4">
            {/* Provider Selector */}
            <div className="rounded-xl border border-border bg-card p-4">
              <div className="flex items-center justify-between mb-3">
                <h3 className="font-semibold">Provider</h3>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  onClick={handleSyncZones}
                  disabled={isSyncing}
                  title="Sync zones"
                  aria-label="Sync zones"
                >
                  <RefreshCw className={`h-4 w-4 ${isSyncing ? 'animate-spin' : ''}`} />
                </Button>
              </div>
              <select
                value={selectedProvider?.id || ''}
                onChange={(e) => {
                  const provider = providers.find((p) => p.id === e.target.value)
                  setSelectedProvider(provider || null)
                  if (provider?.zones.length) {
                    setSelectedZone(provider.zones[0])
                    fetchRecords(provider.zones[0].zone_id)
                  } else {
                    setSelectedZone(null)
                    setRecords([])
                  }
                }}
                className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
              >
                {providers.map((provider) => (
                  <option key={provider.id} value={provider.id}>
                    {provider.name}
                  </option>
                ))}
              </select>
            </div>

            {/* Zones List */}
            <div className="rounded-xl border border-border bg-card">
              <div className="border-b border-border p-4">
                <h3 className="font-semibold">Zones</h3>
              </div>
              <div className="p-2">
                {selectedProvider?.zones.length === 0 ? (
                  <p className="text-sm text-muted-foreground text-center py-4">
                    No zones found. Click sync to fetch zones.
                  </p>
                ) : (
                  <div className="space-y-1">
                    {selectedProvider?.zones.map((zone) => (
                      <Button
                        key={zone.id}
                        variant={selectedZone?.id === zone.id ? 'secondary' : 'ghost'}
                        size="lg"
                        onClick={() => handleSelectZone(zone)}
                        className="w-full justify-between"
                        aria-pressed={selectedZone?.id === zone.id}
                      >
                        <div className="flex items-center gap-2">
                          <Globe className="h-4 w-4" />
                          <span data-private="domain">{zone.domain}</span>
                        </div>
                        <span className="text-xs text-muted-foreground">
                          {zone.records_count} records
                        </span>
                      </Button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Records */}
          <div className="lg:col-span-3">
            {selectedZone ? (
              <div className="rounded-xl border border-border bg-card">
                <div className="border-b border-border p-4 flex items-center justify-between">
                  <div>
                    <h3 className="font-semibold" data-private="domain">{selectedZone.domain}</h3>
                    <p className="text-sm text-muted-foreground">
                      {records.length} DNS records
                    </p>
                  </div>
                  <Button
                    onClick={handleCreateRecord}
                  >
                    <Plus className="h-4 w-4" />
                    Add Record
                  </Button>
                </div>

                {isLoadingRecords ? (
                  <div className="p-8 text-center text-muted-foreground">
                    Loading records...
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full">
                      <thead>
                        <tr className="border-b border-border">
                          <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                            Type
                          </th>
                          <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            Name
                          </th>
                          <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                            Content
                          </th>
                          <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                            Proxy
                          </th>
                          <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                            Linked
                          </th>
                          <th className="px-2 py-3 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground">
                            <span className="max-md:sr-only">Actions</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {records.map((record) => (
                          <tr key={record.id} className="hover:bg-muted/50">
                            <td className="px-2 py-3 sm:px-4 hidden md:table-cell">
                              <span
                                className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${getRecordTypeColor(
                                  record.type
                                )}`}
                              >
                                {record.type}
                              </span>
                            </td>
                            <td className="px-2 py-3 sm:px-4 text-sm font-mono wrap-break-word" data-private="domain">
                              {/* A line may break after any dot, so a long name wraps between its labels. */}
                              {record.name.split('.').map((label, i, all) => (
                                <Fragment key={i}>
                                  {label}
                                  {i < all.length - 1 && <>.<wbr /></>}
                                </Fragment>
                              ))}
                              {/* Phones: the type and content sit under the name (their columns are hidden). */}
                              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground md:hidden">
                                <span className={`inline-flex px-2 py-0.5 rounded font-sans font-medium ${getRecordTypeColor(record.type)}`}>
                                  {record.type}
                                </span>
                                <span className="min-w-0 break-all" data-private="address">{record.content}</span>
                              </div>
                            </td>
                            <td className="px-2 py-3 sm:px-4 text-sm font-mono hidden md:table-cell" data-private="address">
                              {/* Table cells ignore max-width, so the content caps its own width. */}
                              <div className="max-w-48 truncate 2xl:max-w-xs" title={record.content}>
                                {record.content}
                              </div>
                            </td>
                            <td className="px-2 py-3 sm:px-4 hidden md:table-cell">
                              <span title={record.proxied ? "Proxied" : "DNS Only"}>
                                <Cloud className={`h-4 w-4 ${record.proxied ? 'text-orange-700 dark:text-orange-400' : 'text-muted-foreground'}`} />
                              </span>
                            </td>
                            <td className="px-2 py-3 sm:px-4 hidden md:table-cell">
                              {record.linked_proxy_host_id ? (
                                <span title="Linked to proxy host">
                                  <CheckCircle className="h-4 w-4 text-green-600 dark:text-green-400" />
                                </span>
                              ) : (
                                <span className="text-muted-foreground">-</span>
                              )}
                            </td>
                            <td className="px-2 py-3 sm:px-4 text-right">
                              <div className="flex items-center justify-end gap-1">
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  onClick={() => handleEditRecord(record)}
                                  aria-label="Edit record"
                                >
                                  <Pencil className="h-4 w-4" />
                                </Button>
                                <Button
                                  variant="ghost"
                                  size="icon-sm"
                                  onClick={() => handleDeleteRecord(record)}
                                  className="text-red-600 hover:text-red-600 dark:text-red-400"
                                  aria-label="Delete record"
                                >
                                  <Trash2 className="h-4 w-4" />
                                </Button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            ) : (
              <div className="rounded-xl border border-border bg-card p-12 text-center">
                <Globe className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
                <p className="text-muted-foreground">Select a zone to view DNS records</p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Add Provider Dialog */}
      <Modal
        open={showProviderDialog}
        onOpenChange={setShowProviderDialog}
        size="md"
        srTitle="Dns — Provider"
      >
        <ModalBody className="p-0">
            <div className="border-b border-border p-6">
              <h2 className="text-xl font-semibold">Add DNS Provider</h2>
            </div>

            <form onSubmit={handleSubmitProvider} className="p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium mb-2">Name</label>
                <input
                  type="text"
                  value={providerName}
                  onChange={(e) => setProviderName(e.target.value)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                  placeholder="My Cloudflare Account"
                  required
                />
              </div>

              <div>
                <label className="block text-sm font-medium mb-2">Provider</label>
                <select
                  value={providerType}
                  onChange={(e) => setProviderType(e.target.value as any)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                >
                  <option value="cloudflare">Cloudflare</option>
                  <option value="godaddy" disabled>GoDaddy (coming soon)</option>
                </select>
              </div>

              {providerType === 'cloudflare' && (
                <>
                  <div>
                    <label className="block text-sm font-medium mb-2">API Token</label>
                    <input
                      type="password"
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                      placeholder="Your Cloudflare API Token"
                      required
                    />
                  </div>
                  <div className="rounded-lg bg-muted/50 p-3 text-sm">
                    <p className="font-medium mb-2">Required API Token Permissions:</p>
                    <ul className="list-disc list-inside space-y-1 text-muted-foreground">
                      <li><strong>Zone:Zone:Read</strong> - to list your domains</li>
                      <li><strong>Zone:DNS:Read</strong> - to view DNS records</li>
                      <li><strong>Zone:DNS:Edit</strong> - to create/modify DNS records</li>
                    </ul>
                    <p className="mt-2 text-xs">
                      Create a token at: Cloudflare Dashboard → My Profile → API Tokens → Create Token
                    </p>
                  </div>
                </>
              )}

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
                  onClick={() => setShowProviderDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  type="submit"
                  disabled={isSubmitting}
                >
                  {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
                  Add Provider
                </Button>
              </div>
            </form>
        </ModalBody>
      </Modal>

      {/* Add/Edit Record Dialog */}
      <Modal
        open={showRecordDialog}
        onOpenChange={setShowRecordDialog}
        size="md"
        srTitle="Dns — Record"
      >
        <ModalBody className="p-0">
            <div className="border-b border-border p-4 sm:p-6">
              <h2 className="text-xl font-semibold">
                {editingRecord ? 'Edit DNS Record' : 'Add DNS Record'}
              </h2>
            </div>

            <form onSubmit={handleSubmitRecord} className="p-4 sm:p-6 space-y-4">
              <div>
                <label className="block text-sm font-medium mb-2">Type</label>
                <select
                  value={recordType}
                  onChange={(e) => setRecordType(e.target.value as any)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                >
                  <option value="A">A</option>
                  <option value="AAAA">AAAA</option>
                  <option value="CNAME">CNAME</option>
                  <option value="TXT">TXT</option>
                  <option value="MX">MX</option>
                </select>
              </div>

              <div>
                <label className="block text-sm font-medium mb-2">Name</label>
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={recordName}
                    onChange={(e) => setRecordName(e.target.value)}
                    className="min-w-0 flex-1 px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                    placeholder="subdomain"
                    required
                  />
                  <span className="min-w-0 max-w-[50%] break-all text-muted-foreground">.{selectedZone?.domain}</span>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Use @ for the root domain
                </p>
              </div>

              <div>
                <label className="block text-sm font-medium mb-2">
                  {recordType === 'A' || recordType === 'AAAA'
                    ? 'IP Address'
                    : recordType === 'CNAME'
                    ? 'Target'
                    : 'Content'}
                </label>
                <input
                  type="text"
                  value={recordContent}
                  onChange={(e) => setRecordContent(e.target.value)}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                  placeholder={
                    recordType === 'A'
                      ? '192.168.1.1'
                      : recordType === 'CNAME'
                      ? 'target.example.com'
                      : 'Record content'
                  }
                  required
                />
              </div>

              <div>
                <label className="block text-sm font-medium mb-2">TTL (seconds)</label>
                <select
                  value={recordTtl}
                  onChange={(e) => setRecordTtl(parseInt(e.target.value))}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                >
                  <option value={1}>Auto</option>
                  <option value={60}>1 minute</option>
                  <option value={300}>5 minutes</option>
                  <option value={3600}>1 hour</option>
                  <option value={86400}>1 day</option>
                </select>
              </div>

              {(recordType === 'A' || recordType === 'AAAA' || recordType === 'CNAME') && (
                <div className="flex items-center justify-between gap-4">
                  <div className="min-w-0">
                    <p className="font-medium">Proxy through Cloudflare</p>
                    <p className="text-sm text-muted-foreground">
                      Enable Cloudflare's CDN and protection
                    </p>
                  </div>
                  <Switch
                    checked={recordProxied}
                    onCheckedChange={setRecordProxied}
                    aria-label="Proxy through Cloudflare"
                  />
                </div>
              )}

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
                  onClick={() => setShowRecordDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  type="submit"
                  disabled={isSubmitting}
                >
                  {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
                  {editingRecord ? 'Save Changes' : 'Add Record'}
                </Button>
              </div>
            </form>
        </ModalBody>
      </Modal>
    </div>
  )
}
