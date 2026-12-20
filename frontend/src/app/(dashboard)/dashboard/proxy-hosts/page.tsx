'use client'

import { useState } from 'react'
import Link from 'next/link'
import { useQueryClient } from '@tanstack/react-query'
import { useProxyHosts, useProxyHostGroups, type ProxyHostListResult } from '@/lib/queries/proxy-hosts'
import { useCertificates } from '@/lib/queries/dashboard'
import { useAccessLists, useAuthWalls } from '@/lib/queries/access'
import { proxyHostKeys, certificateKeys, accessListKeys } from '@/lib/queries/keys'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  Globe,
  Plus,
  MoreHorizontal,
  FileBarChart,
  Shield,

  Pencil,
  Trash2,
  Power,
  PowerOff,
  Loader2,
  ExternalLink,
  MapPin,
  Settings,
  Layers,
  Monitor,
  Zap,
  Bug,
  FileText,
  Lock,
  Cable,
  Gauge,
  HardDrive,
  ArrowRightLeft,
  RefreshCw,
  X,
  FolderPlus,
} from 'lucide-react'
import api from '@/lib/api'
import { useConfirm } from '@/components/confirm-dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Textarea } from '@/components/ui/textarea'
import { HostConfigPanel } from '@/components/proxy-hosts/host-config-panel'
import { EdgeBadge, EdgeSettings } from '@/components/proxy-hosts/edge-settings'
import { coveringDomain, useEdgeDomains, type EdgeDomain } from '@/lib/queries/edge'
import {
  BackendsSection,
  LoadBalancedBadge,
  backendsFromHost,
  groupErrors,
  lbSettingsPayload,
  serversPayload,
  type BackendsValue,
} from '@/components/proxy-hosts/backends-section'
import { Modal, ModalHeader, ModalTitle, ModalBody, ModalFooter } from '@/components/ui/modal'
import type { ProxyHost, ProxyHostGroup, ProxyLocation, Certificate, AccessList, AuthWall } from '@/types'
import {
  GroupNameDialog,
  HostSections,
  buildSections,
  layoutPayload,
  type HostSection,
} from '@/components/proxy-hosts/host-groups'
import { PageHeader } from '@/components/page-header'
import { Globe as HeaderIcon } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { ContentSkeleton, LoadError } from '@/components/load-state'

type TabType = 'details' | 'locations' | 'advanced' | 'config'

interface FormData {
  domain_names: string[]
  forward_scheme: 'http' | 'https'
  forward_host: string
  forward_port: number
  ssl_enabled: boolean
  certificate_id: string | null
  access_list_id: string | null
  auth_wall_id: string | null
  http2_support: boolean
  hsts_enabled: boolean
  hsts_subdomains: boolean
  websockets_support: boolean
  block_exploits: boolean
  honeypot_enabled: boolean
  advanced_config: string | null
  server_advanced_config: string | null
  client_max_body_size: string
  proxy_buffering: boolean
  proxy_buffer_size: string
  proxy_buffers: string
  cdn_provider: 'none' | 'cloudflare' | 'imperva' | 'generic'
  origin_lock: boolean
  origin_lock_allow_lan: boolean
  proxy_connect_timeout: number
  proxy_send_timeout: number
  proxy_read_timeout: number
  cache_enabled: boolean
  cache_valid: string | null
  cache_bypass: string | null
  rate_limit_enabled: boolean
  rate_limit_requests: number
  rate_limit_period: string
  rate_limit_burst: number
  custom_error_pages: Record<string, string> | null
  traffic_logging_enabled: boolean
  group_id: string | null
}

interface LocationFormData {
  path: string
  match_type: 'prefix' | 'exact' | 'regex' | 'regex_case_insensitive'
  priority: number
  forward_scheme: 'http' | 'https'
  forward_host: string
  forward_port: number
  websockets_support: boolean
  cache_enabled: boolean
  cache_valid?: string
  rate_limit_enabled: boolean
  rate_limit_requests: number
  rate_limit_period: string
  rate_limit_burst: number
  proxy_connect_timeout: number
  proxy_send_timeout: number
  proxy_read_timeout: number
  advanced_config?: string | null
}

const defaultFormData: FormData = {
  domain_names: [],
  forward_scheme: 'http',
  forward_host: '',
  forward_port: 80,
  ssl_enabled: false,
  certificate_id: null,
  access_list_id: null,
  auth_wall_id: null,
  http2_support: true,
  hsts_enabled: false,
  hsts_subdomains: false,
  websockets_support: true,
  block_exploits: true,
  honeypot_enabled: false,
  advanced_config: null,
  server_advanced_config: null,
  client_max_body_size: '100m',
  proxy_buffering: true,
  proxy_buffer_size: '4k',
  proxy_buffers: '8 4k',
  cdn_provider: 'none',
  origin_lock: false,
  origin_lock_allow_lan: true,
  proxy_connect_timeout: 60,
  proxy_send_timeout: 60,
  proxy_read_timeout: 60,
  cache_enabled: false,
  cache_valid: null,
  cache_bypass: null,
  rate_limit_enabled: false,
  rate_limit_requests: 100,
  rate_limit_period: '1s',
  rate_limit_burst: 50,
  custom_error_pages: null,
  traffic_logging_enabled: false,
  group_id: null,
}

const defaultLocationData: LocationFormData = {
  path: '/',
  match_type: 'prefix',
  priority: 0,
  forward_scheme: 'http',
  forward_host: '',
  forward_port: 80,
  websockets_support: false,
  cache_enabled: false,
  rate_limit_enabled: false,
  rate_limit_requests: 100,
  rate_limit_period: '1s',
  rate_limit_burst: 50,
  proxy_connect_timeout: 60,
  proxy_send_timeout: 60,
  proxy_read_timeout: 60,
  advanced_config: '',
}

export default function ProxyHostsPage() {
  const confirm = useConfirm()
  const queryClient = useQueryClient()

  // React Query handles the four initial parallel fetches with caching, dedupe,
  // and stale-while-revalidate. Mutations invalidate via `refetchAll()` below
  // so the cache stays accurate without any manual state syncing.
  const hostsQuery = useProxyHosts({ limit: 100 })
  const certsQuery = useCertificates({ limit: 100 })
  const accessListsQuery = useAccessLists({ limit: 100 })
  const authWallsQuery = useAuthWalls()
  const groupsQuery = useProxyHostGroups()

  const hosts = hostsQuery.data?.items ?? []
  const certificates = certsQuery.data?.items ?? []
  const accessLists = accessListsQuery.data?.items ?? []
  const authWalls = authWallsQuery.data ?? []
  const groups = groupsQuery.data ?? []
  const sections = buildSections(hosts, groups)
  const isLoading =
    hostsQuery.isPending ||
    certsQuery.isPending ||
    accessListsQuery.isPending ||
    authWallsQuery.isPending

  const refetchAll = () => {
    queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })
    queryClient.invalidateQueries({ queryKey: certificateKeys.all })
    queryClient.invalidateQueries({ queryKey: accessListKeys.all })
    queryClient.invalidateQueries({ queryKey: ['auth-walls'] })
  }

  const fetchData = () => {
    // Backwards-compat shim: every call site that used to refetch all four
    // resources after a mutation now just bumps the React Query cache.
    refetchAll()
  }
  const [showDialog, setShowDialog] = useState(false)
  const [editingHost, setEditingHost] = useState<ProxyHost | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [activeTab, setActiveTab] = useState<TabType>('details')

  // Form state
  const [formData, setFormData] = useState<FormData>(defaultFormData)
  // A new host takes its domain's edge defaults (Domains page) until the CDN settings are changed by hand.
  const [edgeTouched, setEdgeTouched] = useState(false)
  const { data: edgeDomains = [] } = useEdgeDomains()
  const edgeDefaults: EdgeDomain | null =
    !editingHost && !edgeTouched ? coveringDomain(formData.domain_names, edgeDomains) : null
  const withEdgeDefaults = (next: FormData): FormData => {
    if (editingHost || edgeTouched) return next
    const d = coveringDomain(next.domain_names, edgeDomains)
    return d
      ? { ...next, cdn_provider: d.cdn_provider, origin_lock: d.origin_lock, origin_lock_allow_lan: d.origin_lock_allow_lan }
      : { ...next, cdn_provider: 'none', origin_lock: false, origin_lock_allow_lan: true }
  }
  // Single backend vs load-balanced upstream group (and its servers)
  const [backends, setBackends] = useState<BackendsValue>(() => backendsFromHost(null))
  const [domainInput, setDomainInput] = useState('')

  // SSL mode: none = no SSL, existing = pick existing cert, letsencrypt = request new LE cert
  const [sslMode, setSslMode] = useState<'none' | 'existing' | 'letsencrypt'>('none')
  const [leEmail, setLeEmail] = useState('')
  const [sslProgress, setSslProgress] = useState('')

  // Location state
  const [locations, setLocations] = useState<ProxyLocation[]>([])
  const [showLocationDialog, setShowLocationDialog] = useState(false)
  const [editingLocation, setEditingLocation] = useState<ProxyLocation | null>(null)
  const [locationForm, setLocationForm] = useState<LocationFormData>(defaultLocationData)

  // Derive unique previous LE emails from existing certificates
  const previousLeEmails = Array.from(
    new Set(
      certificates
        .map((c) => c.letsencrypt_email)
        .filter((e): e is string => !!e)
    )
  )

  const resetForm = () => {
    setFormData(defaultFormData)
    setEdgeTouched(false)
    setBackends(backendsFromHost(null))
    setDomainInput('')
    setError('')
    setActiveTab('details')
    setLocations([])
    setSslMode('none')
    setLeEmail(previousLeEmails[0] || '')
    setSslProgress('')
  }

  const handleCreate = (groupId: string | null = null) => {
    resetForm()
    setFormData({ ...defaultFormData, group_id: groupId })
    setEditingHost(null)
    setShowDialog(true)
  }

  // Groups and ordering (layout only; never reaches nginx)
  const [groupDialogOpen, setGroupDialogOpen] = useState(false)
  const [renamingGroup, setRenamingGroup] = useState<ProxyHostGroup | null>(null)

  const handleAddGroup = () => {
    setRenamingGroup(null)
    setGroupDialogOpen(true)
  }

  const handleRenameGroup = (group: ProxyHostGroup) => {
    setRenamingGroup(group)
    setGroupDialogOpen(true)
  }

  const handleSaveGroup = async (name: string) => {
    if (renamingGroup) {
      await api.put(`/api/proxy-hosts/groups/${renamingGroup.id}`, { name })
      toastSuccess('Group renamed')
    } else {
      await api.post('/api/proxy-hosts/groups', { name })
      toastSuccess('Group added')
    }
    queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })
  }

  const handleDeleteGroup = async (group: ProxyHostGroup) => {
    const count = hosts.filter((h) => h.group_id === group.id).length
    const description =
      count > 0
        ? `Delete the group "${group.name}"? Its ${count} host${count === 1 ? '' : 's'} will move to Ungrouped; no host is deleted.`
        : `Delete the group "${group.name}"?`
    if (!(await confirm({ description, variant: 'destructive' }))) return
    try {
      await api.delete(`/api/proxy-hosts/groups/${group.id}`)
      toastSuccess('Group deleted')
    } catch (error: any) {
      toastError(error.response?.data?.detail || 'Failed to delete group')
    } finally {
      queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })
    }
  }

  const handleLayoutChange = async (next: HostSection[]) => {
    // Show the new order straight away; the server's answer replaces it.
    const placement = new Map<string, { group_id: string | null; sort_order: number }>()
    next.forEach((section) =>
      section.hosts.forEach((host, index) =>
        placement.set(host.id, { group_id: section.group?.id ?? null, sort_order: index })
      )
    )
    const groupOrder = new Map<string, number>()
    next.forEach((section) => {
      if (section.group) groupOrder.set(section.group.id, groupOrder.size)
    })
    await queryClient.cancelQueries({ queryKey: proxyHostKeys.all })
    queryClient.setQueriesData<ProxyHostListResult>({ queryKey: proxyHostKeys.lists() }, (old) =>
      old ? { ...old, items: old.items.map((h) => ({ ...h, ...placement.get(h.id) })) } : old
    )
    queryClient.setQueryData<ProxyHostGroup[]>(proxyHostKeys.groups(), (old) =>
      old?.map((g) => ({ ...g, sort_order: groupOrder.get(g.id) ?? g.sort_order }))
    )
    try {
      await api.put('/api/proxy-hosts/groups/layout', layoutPayload(next))
    } catch (error: any) {
      toastError(error.response?.data?.detail || 'Failed to save the new order')
    } finally {
      queryClient.invalidateQueries({ queryKey: proxyHostKeys.all })
    }
  }

  const handleEdit = (host: ProxyHost) => {
    setFormData({
      domain_names: host.domain_names,
      forward_scheme: host.forward_scheme,
      forward_host: host.forward_host,
      forward_port: host.forward_port,
      ssl_enabled: host.ssl_enabled,
      certificate_id: host.certificate_id || null,
      access_list_id: host.access_list_id || null,
      auth_wall_id: host.auth_wall_id || null,
      http2_support: host.http2_support,
      hsts_enabled: host.hsts_enabled,
      hsts_subdomains: host.hsts_subdomains,
      websockets_support: host.websockets_support,
      block_exploits: host.block_exploits,
      honeypot_enabled: host.honeypot_enabled,
      advanced_config: host.advanced_config || null,
      server_advanced_config: host.server_advanced_config || null,
      client_max_body_size: host.client_max_body_size,
      proxy_buffering: host.proxy_buffering,
      proxy_buffer_size: host.proxy_buffer_size,
      proxy_buffers: host.proxy_buffers,
      // ?? 60 keeps these inputs controlled against an API that predates the
      // host-level timeout columns
      cdn_provider: host.cdn_provider ?? 'none',
      origin_lock: host.origin_lock ?? false,
      origin_lock_allow_lan: host.origin_lock_allow_lan ?? true,
      proxy_connect_timeout: host.proxy_connect_timeout ?? 60,
      proxy_send_timeout: host.proxy_send_timeout ?? 60,
      proxy_read_timeout: host.proxy_read_timeout ?? 60,
      cache_enabled: host.cache_enabled,
      cache_valid: host.cache_valid || null,
      cache_bypass: host.cache_bypass || null,
      rate_limit_enabled: host.rate_limit_enabled,
      rate_limit_requests: host.rate_limit_requests,
      rate_limit_period: host.rate_limit_period,
      rate_limit_burst: host.rate_limit_burst,
      custom_error_pages: host.custom_error_pages || null,
      traffic_logging_enabled: host.traffic_logging_enabled,
      group_id: host.group_id ?? null,
    })
    setLocations(host.locations || [])
    setBackends(backendsFromHost(host))
    setDomainInput('')
    setEdgeTouched(true)
    setEditingHost(host)
    setShowDialog(true)
    setActiveTab('details')
    setSslMode(host.ssl_enabled ? 'existing' : 'none')
    setLeEmail(previousLeEmails[0] || '')
    setSslProgress('')
  }

  const handleAddDomain = () => {
    if (domainInput.trim() && !formData.domain_names.includes(domainInput.trim())) {
      setFormData(
        withEdgeDefaults({
          ...formData,
          domain_names: [...formData.domain_names, domainInput.trim()],
        })
      )
      setDomainInput('')
    }
  }

  const handleRemoveDomain = (domain: string) => {
    setFormData(
      withEdgeDefaults({
        ...formData,
        domain_names: formData.domain_names.filter((d) => d !== domain),
      })
    )
  }

  const handleSubmit = async (e?: React.FormEvent | React.MouseEvent) => {
    e?.preventDefault()
    setError('')
    setIsSubmitting(true)

    try {
      if (formData.domain_names.length === 0) {
        setError('At least one domain is required')
        setIsSubmitting(false)
        return
      }

      const backendProblems = groupErrors(backends)
      if (backendProblems.length > 0) {
        setError(backendProblems[0])
        setActiveTab('details')
        setIsSubmitting(false)
        return
      }

      // A load-balanced host still carries a forward host (the list shows it and
      // "Open Site Locally" uses it): keep it pointed at the first primary server.
      const firstPrimary =
        backends.mode === 'balanced'
          ? backends.servers.find((s) => s.enabled && !s.backup) ?? backends.servers[0]
          : undefined
      const hostFields = {
        ...formData,
        ...(firstPrimary ? { forward_host: firstPrimary.host.trim(), forward_port: firstPrimary.port } : {}),
        ...lbSettingsPayload(backends),
      }
      const upstream_servers = serversPayload(backends)

      if (sslMode === 'letsencrypt' && !editingHost) {
        // Multi-step: create host without SSL → request LE cert → attach cert
        if (!leEmail) {
          setError('Email is required for Let\'s Encrypt')
          setIsSubmitting(false)
          return
        }

        // Step 1: Create host without SSL so nginx serves the domain for ACME challenge
        setSslProgress('Creating host...')
        const hostRes = await api.post('/api/proxy-hosts', {
          ...hostFields,
          upstream_servers,
          ssl_enabled: false,
          certificate_id: null,
        })
        const newHostId = hostRes.data.id

        // Step 2: Request LE certificate
        setSslProgress('Requesting SSL certificate...')
        const certName = formData.domain_names[0].replace(/^\*\./, 'wildcard.')
        const certRes = await api.post('/api/certificates/letsencrypt', {
          name: certName,
          domain_names: formData.domain_names,
          email: leEmail,
        })
        const certId = certRes.data.id

        // Step 3: Poll certificate status until valid or failed
        setSslProgress('Issuing certificate (this may take 30-60s)...')
        const maxAttempts = 30
        let attempt = 0
        let certReady = false
        while (attempt < maxAttempts) {
          await new Promise((r) => setTimeout(r, 2000))
          const statusRes = await api.get(`/api/certificates/${certId}`)
          if (statusRes.data.status === 'valid') {
            certReady = true
            break
          }
          if (statusRes.data.status === 'error') {
            throw new Error(statusRes.data.error_message || 'Certificate issuance failed')
          }
          attempt++
        }

        if (!certReady) {
          throw new Error('Certificate issuance timed out. Check Certificates page for status.')
        }

        // Step 4: Update host to enable SSL with the new cert
        setSslProgress('Enabling SSL on host...')
        // Servers were created with the host in step 1; leave them as they are
        await api.put(`/api/proxy-hosts/${newHostId}`, {
          ...hostFields,
          ssl_enabled: true,
          certificate_id: certId,
        })

        setSslProgress('')
        setShowDialog(false)
        fetchData()
        toastSuccess('Proxy host created with SSL certificate')
      } else {
        // Normal flow: create/update host directly
        const submitData = { ...hostFields, upstream_servers }
        if (sslMode === 'none') {
          submitData.ssl_enabled = false
          submitData.certificate_id = null
        }

        if (editingHost) {
          await api.put(`/api/proxy-hosts/${editingHost.id}`, submitData)
        } else {
          await api.post('/api/proxy-hosts', submitData)
        }

        setShowDialog(false)
        fetchData()
        toastSuccess(editingHost ? 'Proxy host updated' : 'Proxy host created')
      }
    } catch (err: any) {
      const detail = err.response?.data?.detail || err.message || 'Failed to save proxy host'
      setError(detail)
      toastError(detail)
      setSslProgress('')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleToggleEnabled = async (host: ProxyHost) => {
    try {
      if (host.enabled) {
        await api.post(`/api/proxy-hosts/${host.id}/disable`)
      } else {
        await api.post(`/api/proxy-hosts/${host.id}/enable`)
      }
      fetchData()
      toastSuccess(host.enabled ? 'Proxy host disabled' : 'Proxy host enabled')
    } catch (error: any) {
      console.error('Failed to toggle host:', error)
      toastError(error.response?.data?.detail || 'Failed to toggle proxy host')
    }

  }

  const [reloadingHost, setReloadingHost] = useState<string | null>(null)

  const handleReload = async (host: ProxyHost) => {
    setReloadingHost(host.id)
    try {
      // Re-enable triggers config regeneration and nginx reload
      await api.post(`/api/proxy-hosts/${host.id}/enable`)
      fetchData()
      toastSuccess(`${host.domain_names[0]} reloaded`)
    } catch (error: any) {
      toastError(error.response?.data?.detail || 'Failed to reload proxy host')
    } finally {
      setReloadingHost(null)
    }
  }

  const handleDelete = async (host: ProxyHost) => {
    if (!(await confirm({ description: `Are you sure you want to delete ${host.domain_names[0]}?`, variant: 'destructive' }))) return

    try {
      await api.delete(`/api/proxy-hosts/${host.id}`)
      fetchData()
      toastSuccess('Proxy host deleted')
    } catch (error: any) {
      console.error('Failed to delete host:', error)
      toastError(error.response?.data?.detail || 'Failed to delete proxy host')
    }

  }

  // Location handlers
  const handleAddLocation = () => {
    setLocationForm(defaultLocationData)
    setEditingLocation(null)
    setShowLocationDialog(true)
  }

  const handleEditLocation = (location: ProxyLocation) => {
    setLocationForm({
      path: location.path,
      match_type: location.match_type,
      priority: location.priority,
      forward_scheme: location.forward_scheme,
      forward_host: location.forward_host,
      forward_port: location.forward_port,
      websockets_support: location.websockets_support,
      cache_enabled: location.cache_enabled,
      cache_valid: location.cache_valid || undefined,
      rate_limit_enabled: location.rate_limit_enabled,
      rate_limit_requests: location.rate_limit_requests,
      rate_limit_period: location.rate_limit_period,
      rate_limit_burst: location.rate_limit_burst,
      proxy_connect_timeout: location.proxy_connect_timeout,
      proxy_send_timeout: location.proxy_send_timeout,
      proxy_read_timeout: location.proxy_read_timeout,
      advanced_config: location.advanced_config || '',
    })
    setEditingLocation(location)
    setShowLocationDialog(true)
  }

  const handleSaveLocation = async () => {
    if (!editingHost) return

    // An empty textarea means "no custom directives", not an empty config line
    const payload = {
      ...locationForm,
      advanced_config: locationForm.advanced_config?.trim() || null,
    }

    try {
      if (editingLocation) {
        await api.put(
          `/api/proxy-hosts/${editingHost.id}/locations/${editingLocation.id}`,
          payload
        )
      } else {
        await api.post(`/api/proxy-hosts/${editingHost.id}/locations`, payload)
      }

      // Refresh locations
      const res = await api.get(`/api/proxy-hosts/${editingHost.id}/locations`)
      setLocations(res.data)
      setShowLocationDialog(false)
      toastSuccess(editingLocation ? 'Location updated' : 'Location created')
    } catch (err: any) {
      console.error('Failed to save location:', err)
      toastError(err.response?.data?.detail || 'Failed to save location')
    }
  }

  const handleDeleteLocation = async (location: ProxyLocation) => {
    if (!editingHost) return
    if (!(await confirm({ description: `Delete location ${location.path}?`, variant: 'destructive' }))) return

    try {
      await api.delete(`/api/proxy-hosts/${editingHost.id}/locations/${location.id}`)
      const res = await api.get(`/api/proxy-hosts/${editingHost.id}/locations`)
      setLocations(res.data)
      toastSuccess('Location deleted')
    } catch (err: any) {
      console.error('Failed to delete location:', err)
      toastError(err.response?.data?.detail || 'Failed to delete location')
    }
  }

  const loadFailed = hostsQuery.isError
  return (
    <div className="space-y-6">
      <PageHeader
        icon={HeaderIcon}
        title="Proxy Hosts"
        description="Manage your reverse proxy configurations"
        actions={
          <>
            <Button size="lg" variant="outline" onClick={handleAddGroup}>
              <FolderPlus className="h-4 w-4" />
              Add Group
            </Button>
            <Button
              size="lg"
              onClick={() => handleCreate()}
            >
              <Plus className="h-4 w-4" />
              Add Proxy Host
            </Button>
          </>
        }
      />

      {/* Proxy Hosts */}
      {isLoading ? (
        <ContentSkeleton rows={5} />
      ) : loadFailed ? (
        <LoadError what="proxy hosts" onRetry={() => hostsQuery.refetch()} />
      ) : hosts.length === 0 ? (
        <div className="rounded-xl border border-border bg-card px-6 py-12 text-center text-muted-foreground">
          <Globe className="mx-auto h-12 w-12 mb-4 opacity-50" />
          <p>No proxy hosts configured</p>
          <p className="text-sm mt-1">Click &quot;Add Proxy Host&quot; to create one</p>
        </div>
      ) : (
        <HostSections
          sections={sections}
          onLayoutChange={handleLayoutChange}
          onRenameGroup={handleRenameGroup}
          onDeleteGroup={handleDeleteGroup}
          onAddHostToGroup={(group) => handleCreate(group.id)}
          renderHost={(host, { handle, moveMenuItems }) => {
            const locationCount = (host.locations || []).length
            const hasAdvanced = !!(host.advanced_config || host.server_advanced_config)
            const authWall = host.auth_wall_id ? authWalls.find(w => w.id === host.auth_wall_id) : null
            const accessList = host.access_list_id ? accessLists.find(l => l.id === host.access_list_id) : null

            return (
              <div
                key={host.id}
                className={`rounded-xl border bg-card p-4 ${host.enabled ? 'border-border' : 'border-border opacity-60'}`}
              >
                {/* Row 1: Domain, destination, actions */}
                <div className="flex items-start justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    {handle}
                    <Switch
                      checked={host.enabled}
                      onCheckedChange={() => handleToggleEnabled(host)}
                      className="mt-1"
                      aria-label={host.enabled ? 'Disable host' : 'Enable host'}
                      title={host.enabled ? 'Disable host' : 'Enable host'}
                    />
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <a
                          href={`${host.ssl_enabled ? 'https' : 'http'}://${host.domain_names[0]}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="min-w-0 wrap-anywhere font-semibold text-sm sm:text-base hover:text-primary transition-colors"
                          data-private="domain"
                        >
                          {host.domain_names[0]}
                        </a>
                        {host.domain_names.length > 1 && (
                          <span className="text-xs px-2 py-0.5 rounded-full bg-muted text-muted-foreground">
                            +{host.domain_names.length - 1} more
                          </span>
                        )}
                        {!host.enabled && (
                          <span className="text-xs px-2 py-0.5 rounded-full bg-gray-500/10 text-gray-500">
                            Disabled
                          </span>
                        )}
                        <LoadBalancedBadge host={host} />
                        <EdgeBadge host={host} />
                      </div>
                      <a
                        href={`${host.forward_scheme}://${host.forward_host}:${host.forward_port}`}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="text-xs text-muted-foreground hover:text-foreground transition-colors mt-0.5 block truncate"
                        data-private="address"
                      >
                        {host.forward_scheme}://{host.forward_host}:{host.forward_port}
                        {(() => {
                          const others = (host.upstream_servers || []).filter((u) => u.enabled).length - 1
                          return others > 0 ? ` +${others} more` : ''
                        })()}
                      </a>
                    </div>
                  </div>

                  {/* Quick actions. Phones keep only the menu: Reload and Enable/Disable are in it
                      too (and the switch), and the domain needs the room. */}
                  <div className="flex items-center gap-1 shrink-0">
                    <Button
                      variant="ghost"
                      size="icon"
                      type="button"
                      className="max-sm:hidden"
                      onClick={() => handleReload(host)}
                      disabled={reloadingHost === host.id || !host.enabled}
                      title="Reload config"
                      aria-label="Reload config"
                    >
                      <RefreshCw className={`h-4 w-4 ${reloadingHost === host.id ? 'animate-spin' : ''}`} />
                    </Button>
                    <Button
                      variant="ghost"
                      size="icon"
                      type="button"
                      onClick={() => handleToggleEnabled(host)}
                      className={`max-sm:hidden ${host.enabled ? '' : 'text-green-600 hover:text-green-600 dark:text-green-400'}`}
                      title={host.enabled ? 'Disable host' : 'Enable host'}
                      aria-label={host.enabled ? 'Disable host' : 'Enable host'}
                    >
                      {host.enabled ? <PowerOff className="h-4 w-4" /> : <Power className="h-4 w-4" />}
                    </Button>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon" type="button" title="More actions">
                          <MoreHorizontal className="h-4 w-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-48">
                        <DropdownMenuItem onClick={() => handleEdit(host)}>
                          <Pencil className="h-4 w-4" />
                          Edit
                        </DropdownMenuItem>
                        <DropdownMenuItem asChild>
                          <Link href={`/dashboard/proxy-hosts/${host.id}/report`}>
                            <FileBarChart className="h-4 w-4" />
                            Traffic Report
                          </Link>
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => handleToggleEnabled(host)}>
                          {host.enabled ? (
                            <>
                              <PowerOff className="h-4 w-4" />
                              Disable
                            </>
                          ) : (
                            <>
                              <Power className="h-4 w-4" />
                              Enable
                            </>
                          )}
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => handleReload(host)} disabled={!host.enabled}>
                          <RefreshCw className="h-4 w-4" />
                          Reload
                        </DropdownMenuItem>
                        <DropdownMenuItem asChild>
                          <a
                            href={`${host.ssl_enabled ? 'https' : 'http'}://${host.domain_names[0]}`}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            <ExternalLink className="h-4 w-4" />
                            Open Site
                          </a>
                        </DropdownMenuItem>
                        <DropdownMenuItem asChild>
                          <a
                            href={`${host.forward_scheme}://${host.forward_host}:${host.forward_port}`}
                            target="_blank"
                            rel="noopener noreferrer"
                          >
                            <Monitor className="h-4 w-4" />
                            Open Site Locally
                          </a>
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        {moveMenuItems}
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          onClick={() => handleDelete(host)}
                          className="text-red-600 dark:text-red-400 focus:text-red-500"
                        >
                          <Trash2 className="h-4 w-4" />
                          Delete
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </div>

                {/* Row 2: Feature indicators */}
                <div className="mt-3 pt-3 border-t border-border flex flex-wrap gap-x-4 gap-y-1.5 text-xs">
                  {/* SSL / HSTS / HTTP2 */}
                  <span className={`flex items-center gap-1 ${host.ssl_enabled ? 'text-green-600 dark:text-green-400' : 'text-muted-foreground/50'}`}>
                    <Shield className="h-3.5 w-3.5" />
                    SSL
                  </span>
                  <span className={`flex items-center gap-1 ${host.hsts_enabled ? 'text-green-600 dark:text-green-400' : 'text-muted-foreground/50'}`}>
                    <Lock className="h-3.5 w-3.5" />
                    HSTS
                  </span>
                  <span className={`flex items-center gap-1 ${host.http2_support ? 'text-green-600 dark:text-green-400' : 'text-muted-foreground/50'}`}>
                    <Zap className="h-3.5 w-3.5" />
                    HTTP/2
                  </span>

                  <span className="text-border">|</span>

                  {/* Security features */}
                  <span className={`flex items-center gap-1 ${host.websockets_support ? 'text-brand' : 'text-muted-foreground/50'}`}>
                    <Cable className="h-3.5 w-3.5" />
                    WebSocket
                  </span>
                  <span className={`flex items-center gap-1 ${host.block_exploits ? 'text-orange-700 dark:text-orange-400' : 'text-muted-foreground/50'}`}>
                    <Bug className="h-3.5 w-3.5" />
                    Block Exploits
                  </span>
                  <span className={`flex items-center gap-1 ${host.honeypot_enabled ? 'text-amber-700 dark:text-amber-400' : 'text-muted-foreground/50'}`}>
                    <ArrowRightLeft className="h-3.5 w-3.5" />
                    Honeypot
                  </span>
                  <span className={`flex items-center gap-1 ${host.traffic_logging_enabled ? 'text-blue-600 dark:text-blue-400' : 'text-muted-foreground/50'}`}>
                    <FileText className="h-3.5 w-3.5" />
                    Logging
                  </span>

                  {/* Conditional extras */}
                  {host.cache_enabled && (
                    <span className="flex items-center gap-1 text-brand-2">
                      <HardDrive className="h-3.5 w-3.5" />
                      Cache
                    </span>
                  )}
                  {host.rate_limit_enabled && (
                    <span className="flex items-center gap-1 text-yellow-700 dark:text-yellow-400">
                      <Gauge className="h-3.5 w-3.5" />
                      Rate Limit
                    </span>
                  )}
                  {locationCount > 0 && (
                    <span className="flex items-center gap-1 text-blue-600 dark:text-blue-400">
                      <Layers className="h-3.5 w-3.5" />
                      {locationCount} Location{locationCount !== 1 ? 's' : ''}
                    </span>
                  )}
                  {hasAdvanced && (
                    <span className="flex items-center gap-1 text-violet-600 dark:text-violet-400">
                      <Settings className="h-3.5 w-3.5" />
                      Advanced
                    </span>
                  )}
                  {authWall && (
                    <span className="flex items-center gap-1 text-rose-600 dark:text-rose-400">
                      <Shield className="h-3.5 w-3.5" />
                      {authWall.name}
                    </span>
                  )}
                  {accessList && (
                    <span className="flex items-center gap-1 text-teal-600 dark:text-teal-400">
                      <Lock className="h-3.5 w-3.5" />
                      {accessList.name}
                    </span>
                  )}
                </div>
              </div>
            )
          }}
        />
      )}

      <GroupNameDialog
        open={groupDialogOpen}
        onOpenChange={setGroupDialogOpen}
        group={renamingGroup}
        onSave={handleSaveGroup}
      />

      {/* Create/Edit Dialog */}
      <Modal
        open={showDialog}
        onOpenChange={setShowDialog}
        size="3xl"
        // A half-finished Let's Encrypt run must not be dismissed out from under itself.
        dismissible={!isSubmitting}
      >
            <ModalHeader className="p-6">
              <ModalTitle className="text-xl">
                {editingHost ? 'Edit Proxy Host' : 'Add Proxy Host'}
              </ModalTitle>
            </ModalHeader>

            {/* Tabs */}
            <div className="shrink-0 border-b border-border px-6 pb-4">
              <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as TabType)}>
                <TabsList>
                  <TabsTrigger value="details">
                    <Globe />
                    Details
                  </TabsTrigger>
                  {editingHost && (
                    <TabsTrigger value="locations">
                      <MapPin />
                      Locations ({locations.length})
                    </TabsTrigger>
                  )}
                  <TabsTrigger value="advanced">
                    <Settings />
                    Advanced
                  </TabsTrigger>
                  {editingHost && (
                    <TabsTrigger value="config">
                      <FileText />
                      Config
                    </TabsTrigger>
                  )}
                </TabsList>
              </Tabs>
            </div>

            <ModalBody className="p-0 min-h-[400px]">
              {activeTab === 'details' && (
                <form onSubmit={handleSubmit} className="p-6 space-y-6">
                  {/* Domain Names */}
                  <div>
                    <label className="block text-sm font-medium mb-2">Domain Names</label>
                    <div className="flex gap-2 mb-2">
                      <input
                        type="text"
                        value={domainInput}
                        onChange={(e) => setDomainInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault()
                            handleAddDomain()
                          }
                        }}
                        className="min-w-0 flex-1 px-4 py-2 rounded-lg border border-input bg-background focus:outline-hidden focus:ring-2 focus:ring-primary"
                        placeholder="example.com"
                      />
                      <Button
                        variant="outline"
                        size="lg"
                        type="button"
                        onClick={handleAddDomain}
                      >
                        Add
                      </Button>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {formData.domain_names.map((domain) => (
                        <span
                          key={domain}
                          className="inline-flex items-center gap-1 rounded-full bg-primary/10 px-3 py-1 text-sm text-primary"
                        >
                          {domain}
                          <Button
                            variant="ghost"
                            size="icon-xs"
                            type="button"
                            onClick={() => handleRemoveDomain(domain)}
                            className="-mr-1.5 size-5 text-primary hover:bg-primary/10 hover:text-primary"
                            aria-label={`Remove ${domain}`}
                          >
                            <X />
                          </Button>
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Backends: single forward host or a load-balanced group */}
                  <BackendsSection
                    value={backends}
                    onChange={setBackends}
                    forwardScheme={formData.forward_scheme}
                    forwardHost={formData.forward_host}
                    forwardPort={formData.forward_port}
                    onForwardChange={(patch) => setFormData({ ...formData, ...patch })}
                    websocketsSupport={formData.websockets_support}
                    hostId={editingHost?.id}
                  />

                  {/* SSL Settings */}
                  <div className="space-y-4">
                    <label className="block text-sm font-medium">SSL</label>
                    <div className="flex gap-4">
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="sslMode"
                          checked={sslMode === 'none'}
                          onChange={() => {
                            setSslMode('none')
                            setFormData({ ...formData, ssl_enabled: false, certificate_id: null })
                          }}
                          className="h-4 w-4"
                        />
                        <span className="text-sm">None</span>
                      </label>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="sslMode"
                          checked={sslMode === 'existing'}
                          onChange={() => {
                            setSslMode('existing')
                            setFormData({ ...formData, ssl_enabled: true })
                          }}
                          className="h-4 w-4"
                        />
                        <span className="text-sm">Existing Certificate</span>
                      </label>
                      <label className="flex items-center gap-2 cursor-pointer">
                        <input
                          type="radio"
                          name="sslMode"
                          checked={sslMode === 'letsencrypt'}
                          onChange={() => {
                            setSslMode('letsencrypt')
                            setFormData({ ...formData, ssl_enabled: true, certificate_id: null })
                          }}
                          className="h-4 w-4"
                        />
                        <span className="text-sm">New Let&apos;s Encrypt</span>
                      </label>
                    </div>

                    {sslMode === 'existing' && (
                      <div>
                        <label className="block text-sm font-medium mb-2">SSL Certificate</label>
                        <select
                          value={formData.certificate_id || ''}
                          onChange={(e) =>
                            setFormData({
                              ...formData,
                              certificate_id: e.target.value || null,
                            })
                          }
                          className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                        >
                          <option value="">Select certificate...</option>
                          {certificates.map((cert) => (
                            <option key={cert.id} value={cert.id}>
                              {cert.name}
                            </option>
                          ))}
                        </select>
                      </div>
                    )}

                    {sslMode === 'letsencrypt' && (
                      <div className="space-y-3 p-3 rounded-lg border border-input bg-muted/30">
                        <p className="text-xs text-muted-foreground">
                          A Let&apos;s Encrypt certificate will be automatically requested for the domains above.
                        </p>
                        <div>
                          <label className="block text-sm font-medium mb-2">Email for Let&apos;s Encrypt</label>
                          <div className="flex flex-wrap gap-2">
                            <input
                              type="email"
                              value={leEmail}
                              onChange={(e) => setLeEmail(e.target.value)}
                              className="min-w-0 flex-1 px-4 py-2 rounded-lg border border-input bg-background"
                              placeholder="admin@example.com"
                              required
                            />
                            {previousLeEmails.length > 0 && (
                              <select
                                value=""
                                onChange={(e) => {
                                  if (e.target.value) setLeEmail(e.target.value)
                                }}
                                className="px-3 py-2 rounded-lg border border-input bg-background text-sm"
                              >
                                <option value="">Previous...</option>
                                {previousLeEmails.map((email) => (
                                  <option key={email} value={email}>
                                    {email}
                                  </option>
                                ))}
                              </select>
                            )}
                          </div>
                        </div>
                        {sslProgress && (
                          <div className="flex items-center gap-2 text-sm text-blue-600">
                            <Loader2 className="h-3 w-3 animate-spin" />
                            {sslProgress}
                          </div>
                        )}
                      </div>
                    )}

                    {sslMode !== 'none' && (
                      <div className="flex gap-4">
                        <label className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={formData.http2_support}
                            onChange={(e) =>
                              setFormData({ ...formData, http2_support: e.target.checked })
                            }
                            className="h-4 w-4 rounded border-input"
                          />
                          <span className="text-sm">HTTP/2 Support</span>
                        </label>
                        <label className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={formData.hsts_enabled}
                            onChange={(e) =>
                              setFormData({ ...formData, hsts_enabled: e.target.checked })
                            }
                            className="h-4 w-4 rounded border-input"
                          />
                          <span className="text-sm">Enable HSTS</span>
                        </label>
                      </div>
                    )}
                  </div>

                  {/* Hosts-page group (layout only) */}
                  {groups.length > 0 && (
                    <div>
                      <label className="block text-sm font-medium mb-2">Group</label>
                      <select
                        value={formData.group_id || ''}
                        onChange={(e) => setFormData({ ...formData, group_id: e.target.value || null })}
                        className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                      >
                        <option value="">Ungrouped</option>
                        {groups.map((group) => (
                          <option key={group.id} value={group.id}>
                            {group.name}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  {/* Access Control */}
                  <div className="grid grid-cols-2 gap-4">
                    <div>
                      <label className="block text-sm font-medium mb-2">Access List</label>
                      <select
                        value={formData.access_list_id || ''}
                        onChange={(e) =>
                          setFormData({
                            ...formData,
                            access_list_id: e.target.value || null,
                          })
                        }
                        className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                      >
                        <option value="">None</option>
                        {accessLists.map((list) => (
                          <option key={list.id} value={list.id}>
                            {list.name}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className="block text-sm font-medium mb-2">Auth Wall</label>
                      <select
                        value={formData.auth_wall_id || ''}
                        onChange={(e) =>
                          setFormData({
                            ...formData,
                            auth_wall_id: e.target.value || null,
                          })
                        }
                        className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                      >
                        <option value="">None</option>
                        {authWalls.map((wall) => (
                          <option key={wall.id} value={wall.id}>
                            {wall.name}
                          </option>
                        ))}
                      </select>
                    </div>
                  </div>

                  {/* Options */}
                  <div className="space-y-3">
                    <p className="text-sm font-medium">Options</p>
                    <div className="flex flex-wrap gap-6">
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.websockets_support}
                          onChange={(e) =>
                            setFormData({ ...formData, websockets_support: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">WebSocket Support</span>
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.block_exploits}
                          onChange={(e) =>
                            setFormData({ ...formData, block_exploits: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">Block Common Exploits</span>
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.honeypot_enabled}
                          onChange={(e) =>
                            setFormData({ ...formData, honeypot_enabled: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">Honeypot Traps</span>
                      </label>
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.traffic_logging_enabled}
                          onChange={(e) =>
                            setFormData({ ...formData, traffic_logging_enabled: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">Traffic Logging</span>
                      </label>
                    </div>
                  </div>

                  {error && (
                    <div className="p-3 rounded-lg bg-destructive/10 border border-destructive/20 text-destructive text-sm">
                      {error}
                    </div>
                  )}
                </form>
              )}

              {activeTab === 'locations' && editingHost && (
                <div className="p-6 space-y-4">
                  <div className="flex justify-between items-center">
                    <p className="text-sm text-muted-foreground">
                      Custom locations allow different paths to be proxied to different backends.
                    </p>
                    <Button
                      onClick={handleAddLocation}
                    >
                      <Plus className="h-4 w-4" />
                      Add Location
                    </Button>
                  </div>

                  {locations.length === 0 ? (
                    <div className="text-center py-8 text-muted-foreground">
                      <MapPin className="mx-auto h-8 w-8 mb-2 opacity-50" />
                      <p>No custom locations configured</p>
                      <p className="text-sm">All requests use the default backend</p>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {locations.map((loc) => (
                        <div
                          key={loc.id}
                          className="flex items-center justify-between p-3 rounded-lg border border-border bg-muted/50"
                        >
                          <div className="flex items-center gap-4">
                            <code className="text-sm font-mono bg-background px-2 py-1 rounded">
                              {loc.match_type === 'exact' && '= '}
                              {loc.match_type === 'regex' && '~ '}
                              {loc.match_type === 'regex_case_insensitive' && '~* '}
                              {loc.path}
                            </code>
                            <span className="text-muted-foreground">→</span>
                            <span className="text-sm">
                              {loc.forward_scheme}://{loc.forward_host}:{loc.forward_port}
                            </span>
                            <span className="text-xs text-muted-foreground">
                              priority: {loc.priority}
                            </span>
                          </div>
                          <div className="flex flex-wrap gap-2">
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              type="button"
                              onClick={() => handleEditLocation(loc)}
                              aria-label="Edit location"
                            >
                              <Pencil className="h-4 w-4" />
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              type="button"
                              onClick={() => handleDeleteLocation(loc)}
                              className="text-red-600 hover:text-red-600 dark:text-red-400"
                              aria-label="Delete location"
                            >
                              <Trash2 className="h-4 w-4" />
                            </Button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="pt-4 border-t border-border">
                    <p className="text-sm text-muted-foreground">
                      <strong>Default location (/)</strong>:{' '}
                      {backends.mode === 'balanced'
                        ? `load balanced across ${backends.servers.filter((s) => s.enabled).length} servers (Details tab)`
                        : `${formData.forward_scheme}://${formData.forward_host}:${formData.forward_port}`}
                    </p>
                  </div>
                </div>
              )}

              {activeTab === 'advanced' && (
                <div className="p-6 space-y-6">
                  {/* Client IP / CDN, and the origin lock */}
                  <div>
                    <h3 className="text-sm font-medium mb-4">Visitor IP Source &amp; Origin Lock</h3>
                    <EdgeSettings
                      value={{
                        cdn_provider: formData.cdn_provider,
                        origin_lock: formData.origin_lock,
                        origin_lock_allow_lan: formData.origin_lock_allow_lan,
                      }}
                      onChange={(edge) => {
                        setEdgeTouched(true)
                        setFormData({ ...formData, ...edge })
                      }}
                      dnsNames={formData.domain_names}
                      inheritedFrom={edgeDefaults?.domain}
                    />
                  </div>

                  {/* Server Settings */}
                  <div>
                    <h3 className="text-sm font-medium mb-4">Server Settings</h3>
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <label className="block text-sm mb-1">Client Max Body Size</label>
                        <input
                          type="text"
                          value={formData.client_max_body_size}
                          onChange={(e) =>
                            setFormData({ ...formData, client_max_body_size: e.target.value })
                          }
                          className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                          placeholder="100m"
                        />
                      </div>
                      <div className="flex items-end">
                        <label className="flex items-center gap-2">
                          <input
                            type="checkbox"
                            checked={formData.proxy_buffering}
                            onChange={(e) =>
                              setFormData({ ...formData, proxy_buffering: e.target.checked })
                            }
                            className="h-4 w-4 rounded border-input"
                          />
                          <span className="text-sm">Proxy Buffering</span>
                        </label>
                      </div>
                    </div>

                    <div className="mt-4">
                      <label className="block text-sm mb-1">Default Location Timeouts</label>
                      <p className="text-xs text-muted-foreground mb-2">
                        Seconds. These apply to the default <code>/</code> location only.
                        Custom locations carry their own timeouts, set per location on the
                        Locations tab.
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                        <div>
                          <label className="block text-sm mb-1">Connect</label>
                          <input
                            type="number"
                            min={1}
                            value={formData.proxy_connect_timeout}
                            onChange={(e) =>
                              setFormData({
                                ...formData,
                                proxy_connect_timeout: parseInt(e.target.value) || 60,
                              })
                            }
                            className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                          />
                        </div>
                        <div>
                          <label className="block text-sm mb-1">Send</label>
                          <input
                            type="number"
                            min={1}
                            value={formData.proxy_send_timeout}
                            onChange={(e) =>
                              setFormData({
                                ...formData,
                                proxy_send_timeout: parseInt(e.target.value) || 60,
                              })
                            }
                            className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                          />
                        </div>
                        <div>
                          <label className="block text-sm mb-1">Read</label>
                          <input
                            type="number"
                            min={1}
                            value={formData.proxy_read_timeout}
                            onChange={(e) =>
                              setFormData({
                                ...formData,
                                proxy_read_timeout: parseInt(e.target.value) || 60,
                              })
                            }
                            className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                          />
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Caching */}
                  <div>
                    <h3 className="text-sm font-medium mb-4">Caching</h3>
                    <div className="space-y-4">
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.cache_enabled}
                          onChange={(e) =>
                            setFormData({ ...formData, cache_enabled: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">Enable Caching</span>
                      </label>
                      {formData.cache_enabled && (
                        <div className="grid grid-cols-2 gap-4">
                          <div>
                            <label className="block text-sm mb-1">Cache Valid</label>
                            <input
                              type="text"
                              value={formData.cache_valid || ''}
                              onChange={(e) =>
                                setFormData({ ...formData, cache_valid: e.target.value || null })
                              }
                              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                              placeholder="200 302 10m"
                            />
                          </div>
                          <div>
                            <label className="block text-sm mb-1">Cache Bypass</label>
                            <input
                              type="text"
                              value={formData.cache_bypass || ''}
                              onChange={(e) =>
                                setFormData({ ...formData, cache_bypass: e.target.value || null })
                              }
                              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                              placeholder="$http_cache_control"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Rate Limiting */}
                  <div>
                    <h3 className="text-sm font-medium mb-4">Rate Limiting</h3>
                    <div className="space-y-4">
                      <label className="flex items-center gap-2">
                        <input
                          type="checkbox"
                          checked={formData.rate_limit_enabled}
                          onChange={(e) =>
                            setFormData({ ...formData, rate_limit_enabled: e.target.checked })
                          }
                          className="h-4 w-4 rounded border-input"
                        />
                        <span className="text-sm">Enable Rate Limiting</span>
                      </label>
                      {formData.rate_limit_enabled && (
                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                          <div>
                            <label className="block text-sm mb-1">Requests</label>
                            <input
                              type="number"
                              value={formData.rate_limit_requests}
                              onChange={(e) =>
                                setFormData({
                                  ...formData,
                                  rate_limit_requests: parseInt(e.target.value) || 100,
                                })
                              }
                              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                            />
                          </div>
                          <div>
                            <label className="block text-sm mb-1">Period</label>
                            <select
                              value={formData.rate_limit_period}
                              onChange={(e) =>
                                setFormData({ ...formData, rate_limit_period: e.target.value })
                              }
                              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                            >
                              <option value="1s">Per Second</option>
                              <option value="1m">Per Minute</option>
                            </select>
                          </div>
                          <div>
                            <label className="block text-sm mb-1">Burst</label>
                            <input
                              type="number"
                              value={formData.rate_limit_burst}
                              onChange={(e) =>
                                setFormData({
                                  ...formData,
                                  rate_limit_burst: parseInt(e.target.value) || 50,
                                })
                              }
                              className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                            />
                          </div>
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Advanced Config */}
                  <div>
                    <h3 className="text-sm font-medium mb-4">Custom Nginx Configuration</h3>
                    <div className="space-y-4">
                      <div>
                        <label className="block text-sm mb-1">Server-Level Config</label>
                        <Textarea
                          value={formData.server_advanced_config || ''}
                          onChange={(e) =>
                            setFormData({
                              ...formData,
                              server_advanced_config: e.target.value || null,
                            })
                          }
                          className="w-full rounded-lg bg-background font-mono"
                          rows={3}
                          placeholder="# Directives added at server block level"
                        />
                      </div>
                      <div>
                        <label className="block text-sm mb-1">Default Location Config</label>
                        <p className="text-xs text-muted-foreground mb-1">
                          Rendered inside the default <code>/</code> location block only. To
                          add directives to a custom location such as <code>/api</code>, edit
                          that location on the Locations tab — a <code>location</code> block
                          written here is nested inside <code>/</code> and will never be
                          reached.
                        </p>
                        <Textarea
                          value={formData.advanced_config || ''}
                          onChange={(e) =>
                            setFormData({
                              ...formData,
                              advanced_config: e.target.value || null,
                            })
                          }
                          className="w-full rounded-lg bg-background font-mono"
                          rows={3}
                          placeholder="# Directives added inside the default / location block"
                        />
                      </div>
                    </div>
                  </div>

                </div>
              )}

              {activeTab === 'config' && editingHost && <HostConfigPanel hostId={editingHost.id} />}
            </ModalBody>

            {/* Shared footer buttons - visible on all tabs */}
            <ModalFooter className="p-6">
              <Button
                variant="outline"
                size="lg"
                type="button"
                onClick={() => setShowDialog(false)}
              >
                Cancel
              </Button>
              <Button
                size="lg"
                type="button"
                onClick={handleSubmit}
                disabled={isSubmitting}
              >
                {isSubmitting && <Loader2 className="h-4 w-4 animate-spin" />}
                {editingHost ? 'Save Changes' : 'Create'}
              </Button>
            </ModalFooter>
      </Modal>

      {/* Location Dialog */}
      <Modal open={showLocationDialog} onOpenChange={setShowLocationDialog} size="lg">
            <ModalHeader className="p-4">
              <ModalTitle>
                {editingLocation ? 'Edit Location' : 'Add Location'}
              </ModalTitle>
            </ModalHeader>

            <ModalBody className="p-4 space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium mb-1">Path</label>
                  <input
                    type="text"
                    value={locationForm.path}
                    onChange={(e) => setLocationForm({ ...locationForm, path: e.target.value })}
                    className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                    placeholder="/api"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium mb-1">Match Type</label>
                  <select
                    value={locationForm.match_type}
                    onChange={(e) =>
                      setLocationForm({
                        ...locationForm,
                        match_type: e.target.value as any,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                  >
                    <option value="prefix">Prefix</option>
                    <option value="exact">Exact</option>
                    <option value="regex">Regex</option>
                    <option value="regex_case_insensitive">Regex (case insensitive)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium mb-1">Priority</label>
                <input
                  type="number"
                  value={locationForm.priority}
                  onChange={(e) =>
                    setLocationForm({ ...locationForm, priority: parseInt(e.target.value) || 0 })
                  }
                  className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                />
                <p className="text-xs text-muted-foreground mt-1">Higher priority = processed first</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-sm font-medium mb-1">Scheme</label>
                  <select
                    value={locationForm.forward_scheme}
                    onChange={(e) =>
                      setLocationForm({
                        ...locationForm,
                        forward_scheme: e.target.value as 'http' | 'https',
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                  >
                    <option value="http">http</option>
                    <option value="https">https</option>
                  </select>
                </div>
                <div>
                  <label className="block text-sm font-medium mb-1">Host</label>
                  <input
                    type="text"
                    value={locationForm.forward_host}
                    onChange={(e) =>
                      setLocationForm({ ...locationForm, forward_host: e.target.value })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                    placeholder="backend"
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium mb-1">Port</label>
                  <input
                    type="number"
                    value={locationForm.forward_port}
                    onChange={(e) =>
                      setLocationForm({
                        ...locationForm,
                        forward_port: parseInt(e.target.value) || 80,
                      })
                    }
                    className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                  />
                </div>
              </div>

              <div className="flex gap-4">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={locationForm.websockets_support}
                    onChange={(e) =>
                      setLocationForm({ ...locationForm, websockets_support: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-input"
                  />
                  <span className="text-sm">WebSocket</span>
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={locationForm.cache_enabled}
                    onChange={(e) =>
                      setLocationForm({ ...locationForm, cache_enabled: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-input"
                  />
                  <span className="text-sm">Caching</span>
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={locationForm.rate_limit_enabled}
                    onChange={(e) =>
                      setLocationForm({ ...locationForm, rate_limit_enabled: e.target.checked })
                    }
                    className="h-4 w-4 rounded border-input"
                  />
                  <span className="text-sm">Rate Limit</span>
                </label>
              </div>

              <div>
                <label className="block text-sm font-medium mb-1">Timeouts</label>
                <p className="text-xs text-muted-foreground mb-2">
                  Seconds, for this location only. Raise the read timeout for upstreams
                  that can take longer than 60s to respond.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                  <div>
                    <label className="block text-sm mb-1">Connect</label>
                    <input
                      type="number"
                      min={1}
                      value={locationForm.proxy_connect_timeout}
                      onChange={(e) =>
                        setLocationForm({
                          ...locationForm,
                          proxy_connect_timeout: parseInt(e.target.value) || 60,
                        })
                      }
                      className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-sm mb-1">Send</label>
                    <input
                      type="number"
                      min={1}
                      value={locationForm.proxy_send_timeout}
                      onChange={(e) =>
                        setLocationForm({
                          ...locationForm,
                          proxy_send_timeout: parseInt(e.target.value) || 60,
                        })
                      }
                      className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                    />
                  </div>
                  <div>
                    <label className="block text-sm mb-1">Read</label>
                    <input
                      type="number"
                      min={1}
                      value={locationForm.proxy_read_timeout}
                      onChange={(e) =>
                        setLocationForm({
                          ...locationForm,
                          proxy_read_timeout: parseInt(e.target.value) || 60,
                        })
                      }
                      className="w-full px-3 py-2 rounded-lg border border-input bg-background text-sm"
                    />
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-sm font-medium mb-1">
                  Advanced Config (this location only)
                </label>
                <Textarea
                  value={locationForm.advanced_config || ''}
                  onChange={(e) =>
                    setLocationForm({ ...locationForm, advanced_config: e.target.value })
                  }
                  className="w-full rounded-lg bg-background font-mono"
                  rows={4}
                  placeholder="# Directives added inside this location block"
                />
                <p className="text-xs text-muted-foreground mt-1">
                  Raw nginx directives, rendered inside this location&apos;s own block. Do
                  not wrap them in a <code>location {'{ }'}</code> block — that is added
                  for you.
                </p>
              </div>

            </ModalBody>

            <ModalFooter className="p-4">
                <Button
                  variant="outline"
                  size="lg"
                  onClick={() => setShowLocationDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  onClick={handleSaveLocation}
                >
                  {editingLocation ? 'Update' : 'Add'}
                </Button>
            </ModalFooter>
      </Modal>

    </div>
  )
}
