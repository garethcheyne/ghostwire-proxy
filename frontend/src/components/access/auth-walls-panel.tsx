'use client'

import { useState, useEffect } from 'react'
import Image from 'next/image'
import { usePageData } from '@/lib/use-page-data'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  Key,
  Plus,
  MoreHorizontal,
  Trash2,
  Pencil,
  Loader2,
  User,
  Server,
  Shield,
  MonitorSmartphone,
  ShieldCheck,
  Clock,
  XCircle,
  Users,
  Settings2,
  Copy,
  Eye,
  EyeOff,
  RefreshCw,
  TriangleAlert,
} from 'lucide-react'
import { GithubIcon } from '@/components/icons/github-icon'
import api from '@/lib/api'
import { cn } from '@/lib/utils'
import { useConfirm } from '@/components/confirm-dialog'
import { IpAddress } from '@/components/ip-address'
import type { AuthWall, LocalAuthUser, AuthProvider } from '@/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Badge } from '@/components/ui/badge'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { UsedBy, deleteWarning } from '@/components/access/used-by'
import { PageHeader } from '@/components/page-header'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { Key as HeaderIcon } from 'lucide-react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'

const OAUTH_PROVIDER_TYPES = ['google', 'github', 'azure_ad', 'oidc']
const OPEN_WALL_WARNING = 'Any Google account can pass this wall — add allowed emails or domains'

/** One entry per line (commas also split), blanks dropped. */
function parseList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function hasEnabledOAuthProvider(wall: AuthWall | null): boolean {
  return !!wall?.providers?.some((p) => p.enabled && OAUTH_PROVIDER_TYPES.includes(p.provider_type))
}

function OpenWallWarning({ className }: { className?: string }) {
  return (
    <Alert
      variant="destructive"
      className={cn(
        'border-red-500/60 bg-red-500/10 text-red-700 dark:text-red-400 [&>svg]:text-red-600 dark:[&>svg]:text-red-400',
        className
      )}
    >
      <TriangleAlert className="h-4 w-4" />
      <AlertDescription className="font-medium text-red-700 dark:text-red-400">{OPEN_WALL_WARNING}</AlertDescription>
    </Alert>
  )
}

interface AuthSession {
  id: string
  user_type: string
  user_id: string
  username: string
  email?: string
  ip_address?: string
  user_agent?: string
  created_at: string
  expires_at: string
  last_activity_at?: string
  revoked: boolean
}

/** Auth walls list and editor. `embedded` drops the page title (the host page has its own) but keeps the Add button. */
export function AuthWallsPanel({ embedded = false }: { embedded?: boolean }) {
  const [authWalls, setAuthWalls] = useState<AuthWall[]>([])
  const [isLoading, setIsLoading] = useState(true)
  const [loadError, setLoadError] = useState(false)
  const [showWallDialog, setShowWallDialog] = useState(false)
  const [showProviderDialog, setShowProviderDialog] = useState(false)
  const [showUserDialog, setShowUserDialog] = useState(false)
  const [showSessionsDialog, setShowSessionsDialog] = useState(false)
  const [showTotpDialog, setShowTotpDialog] = useState(false)
  const [editingWall, setEditingWall] = useState<AuthWall | null>(null)
  const [selectedWall, setSelectedWall] = useState<AuthWall | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const [error, setError] = useState('')

  // Wall form state
  const [wallName, setWallName] = useState('')
  const [wallAuthType, setWallAuthType] = useState<'basic' | 'oauth' | 'ldap' | 'multi'>('basic')
  const [wallTimeout, setWallTimeout] = useState(3600)
  const [wallTheme, setWallTheme] = useState('default')
  const [wallAllowedEmails, setWallAllowedEmails] = useState('')
  const [wallAllowedDomains, setWallAllowedDomains] = useState('')

  // Provider form state
  const [providerName, setProviderName] = useState('')
  const [providerType, setProviderType] = useState<'google' | 'github' | 'oidc'>('google')
  const [providerClientId, setProviderClientId] = useState('')
  const [providerClientSecret, setProviderClientSecret] = useState('')
  const [providerEnabled, setProviderEnabled] = useState(true)
  const [showSecret, setShowSecret] = useState(false)

  // User form state
  const [userUsername, setUserUsername] = useState('')
  const [userPassword, setUserPassword] = useState('')
  const [userEmail, setUserEmail] = useState('')
  const [userDisplayName, setUserDisplayName] = useState('')

  // Sessions state
  const [sessions, setSessions] = useState<AuthSession[]>([])
  const [loadingSessions, setLoadingSessions] = useState(false)

  // TOTP state
  const [totpSetupData, setTotpSetupData] = useState<{
    secret: string
    provisioning_uri: string
    backup_codes: string[]
  } | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [selectedUser, setSelectedUser] = useState<LocalAuthUser | null>(null)
  const confirm = useConfirm()

  const fetchAuthWalls = async () => {
    try {
      const response = await api.get('/api/auth-walls')
      setLoadError(false)
      setAuthWalls(response.data)
    } catch (error) {
      console.error('Failed to fetch auth walls:', error)
      setLoadError(true)
    } finally {
      setIsLoading(false)
    }
  }

  usePageData(() => { fetchAuthWalls() })

  const fetchSessions = async (wallId: string) => {
    setLoadingSessions(true)
    try {
      const response = await api.get(`/api/auth-walls/${wallId}/sessions`)
      setSessions(response.data)
    } catch (error) {
      console.error('Failed to fetch sessions:', error)
    } finally {
      setLoadingSessions(false)
    }
  }

  const handleCreateWall = () => {
    setWallName('')
    setWallAuthType('basic')
    setWallTimeout(3600)
    setWallTheme('default')
    setWallAllowedEmails('')
    setWallAllowedDomains('')
    setError('')
    setEditingWall(null)
    setShowWallDialog(true)
  }

  const handleEditWall = (wall: AuthWall) => {
    setWallName(wall.name)
    setWallAuthType(wall.auth_type)
    setWallTimeout(wall.session_timeout)
    setWallTheme(wall.theme || 'default')
    setWallAllowedEmails((wall.allowed_emails || []).join('\n'))
    setWallAllowedDomains((wall.allowed_email_domains || []).join('\n'))
    setError('')
    setEditingWall(wall)
    setShowWallDialog(true)
  }

  const handleSubmitWall = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setIsSubmitting(true)

    try {
      const data = {
        name: wallName,
        auth_type: wallAuthType,
        session_timeout: wallTimeout,
        theme: wallTheme,
        allowed_emails: parseList(wallAllowedEmails),
        allowed_email_domains: parseList(wallAllowedDomains),
      }

      if (editingWall) {
        await api.put(`/api/auth-walls/${editingWall.id}`, data)
      } else {
        await api.post('/api/auth-walls', data)
      }

      setShowWallDialog(false)
      fetchAuthWalls()
      toastSuccess(editingWall ? 'Auth wall updated' : 'Auth wall created')
    } catch (err: any) {
      const detail = err.response?.data?.detail
      setError(
        Array.isArray(detail)
          ? detail.map((d: { msg?: string }) => d.msg).filter(Boolean).join('; ')
          : detail || 'Failed to save auth wall'
      )
      toastError('Failed to save auth wall')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDeleteWall = async (wall: AuthWall) => {
    if (!(await confirm({ description: deleteWarning(wall.name, wall.proxy_hosts, 'login wall'), variant: 'destructive' }))) return

    try {
      await api.delete(`/api/auth-walls/${wall.id}`)
      fetchAuthWalls()
      toastSuccess('Auth wall deleted')
    } catch (error) {
      console.error('Failed to delete auth wall:', error)
      toastError('Failed to delete auth wall')
    }
  }

  // Provider handlers
  const handleAddProvider = (wall: AuthWall) => {
    setSelectedWall(wall)
    setProviderName('')
    setProviderType('google')
    setProviderClientId('')
    setProviderClientSecret('')
    setProviderEnabled(true)
    setShowSecret(false)
    setError('')
    setShowProviderDialog(true)
  }

  const handleSubmitProvider = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedWall) return
    setError('')
    setIsSubmitting(true)

    try {
      await api.post(`/api/auth-walls/${selectedWall.id}/providers`, {
        name: providerName || `${providerType.charAt(0).toUpperCase()}${providerType.slice(1)}`,
        provider_type: providerType,
        client_id: providerClientId,
        client_secret: providerClientSecret,
        enabled: providerEnabled,
      })

      setShowProviderDialog(false)
      fetchAuthWalls()
      toastSuccess('Auth provider added')
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add provider')
      toastError('Failed to add provider')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDeleteProvider = async (wallId: string, providerId: string) => {
    try {
      await api.delete(`/api/auth-walls/${wallId}/providers/${providerId}`)
      fetchAuthWalls()
      toastSuccess('Auth provider deleted')
    } catch (error) {
      console.error('Failed to delete provider:', error)
      toastError('Failed to delete provider')
    }
  }

  const handleToggleProvider = async (wallId: string, provider: AuthProvider) => {
    try {
      await api.put(`/api/auth-walls/${wallId}/providers/${provider.id}`, {
        enabled: !provider.enabled,
      })
      fetchAuthWalls()
      toastSuccess(provider.enabled ? 'Provider disabled' : 'Provider enabled')
    } catch (error) {
      console.error('Failed to toggle provider:', error)
      toastError('Failed to toggle provider')
    }
  }

  // User handlers
  const handleAddUser = (wall: AuthWall) => {
    setSelectedWall(wall)
    setUserUsername('')
    setUserPassword('')
    setUserEmail('')
    setUserDisplayName('')
    setError('')
    setShowUserDialog(true)
  }

  const handleSubmitUser = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedWall) return
    setError('')
    setIsSubmitting(true)

    try {
      await api.post(`/api/auth-walls/${selectedWall.id}/users`, {
        username: userUsername,
        password: userPassword,
        email: userEmail || undefined,
        display_name: userDisplayName || undefined,
      })

      setShowUserDialog(false)
      fetchAuthWalls()
      toastSuccess('Auth wall user added')
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to add user')
      toastError('Failed to add user')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDeleteUser = async (wallId: string, userId: string) => {
    if (!(await confirm({ description: 'Are you sure you want to delete this user?', variant: 'destructive' }))) return
    try {
      await api.delete(`/api/auth-walls/${wallId}/users/${userId}`)
      fetchAuthWalls()
      toastSuccess('User deleted')
    } catch (error) {
      console.error('Failed to delete user:', error)
      toastError('Failed to delete user')
    }
  }

  const handleToggleUserActive = async (wallId: string, user: LocalAuthUser) => {
    try {
      await api.put(`/api/auth-walls/${wallId}/users/${user.id}`, {
        is_active: !user.is_active,
      })
      fetchAuthWalls()
      toastSuccess(user.is_active ? 'User deactivated' : 'User activated')
    } catch (error) {
      console.error('Failed to toggle user:', error)
      toastError('Failed to toggle user')
    }
  }

  // Session handlers
  const handleViewSessions = (wall: AuthWall) => {
    setSelectedWall(wall)
    setShowSessionsDialog(true)
    fetchSessions(wall.id)
  }

  const handleRevokeSession = async (sessionId: string) => {
    if (!selectedWall) return
    try {
      await api.post(`/api/auth-walls/${selectedWall.id}/sessions/${sessionId}/revoke`)
      fetchSessions(selectedWall.id)
      toastSuccess('Session revoked')
    } catch (error) {
      console.error('Failed to revoke session:', error)
      toastError('Failed to revoke session')
    }
  }

  const handleRevokeAllSessions = async () => {
    if (!selectedWall) return
    if (!(await confirm({ description: 'Revoke all active sessions? Users will need to log in again.', variant: 'destructive' }))) return
    try {
      await api.post(`/api/auth-walls/${selectedWall.id}/sessions/revoke-all`)
      fetchSessions(selectedWall.id)
      toastSuccess('All sessions revoked')
    } catch (error) {
      console.error('Failed to revoke sessions:', error)
      toastError('Failed to revoke sessions')
    }
  }

  // TOTP handlers
  const handleSetupTotp = async (wall: AuthWall, user: LocalAuthUser) => {
    setSelectedWall(wall)
    setSelectedUser(user)
    setTotpCode('')
    setError('')
    setTotpSetupData(null)
    setShowTotpDialog(true)

    try {
      const response = await api.post(`/api/auth-walls/${wall.id}/users/${user.id}/totp/setup`)
      setTotpSetupData(response.data)
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Failed to setup TOTP')
    }
  }

  const handleVerifyTotp = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedWall || !selectedUser) return
    setError('')
    setIsSubmitting(true)

    try {
      await api.post(`/api/auth-walls/${selectedWall.id}/users/${selectedUser.id}/totp/verify`, {
        code: totpCode,
      })

      setShowTotpDialog(false)
      fetchAuthWalls()
      toastSuccess('Two-factor authentication enabled')
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Invalid code')
      toastError('Invalid code')
    } finally {
      setIsSubmitting(false)
    }
  }

  const handleDisableTotp = async (wallId: string, userId: string) => {
    if (!(await confirm({ description: 'Disable two-factor authentication for this user?', variant: 'destructive' }))) return
    try {
      await api.delete(`/api/auth-walls/${wallId}/users/${userId}/totp`)
      fetchAuthWalls()
      toastSuccess('Two-factor authentication disabled')
    } catch (error) {
      console.error('Failed to disable TOTP:', error)
      toastError('Failed to disable TOTP')
    }
  }

  const getProviderIcon = (type: string) => {
    switch (type) {
      case 'google':
        return (
          <svg className="h-4 w-4" viewBox="0 0 24 24">
            <path
              fill="currentColor"
              d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z"
            />
            <path
              fill="currentColor"
              d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"
            />
            <path
              fill="currentColor"
              d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z"
            />
            <path
              fill="currentColor"
              d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z"
            />
          </svg>
        )
      case 'github':
        return <GithubIcon className="h-4 w-4" />
      default:
        return <Server className="h-4 w-4" />
    }
  }

  const formatDate = (dateString: string) => {
    return new Date(dateString).toLocaleString()
  }

  const addButton = (
    <Button size="lg" onClick={handleCreateWall}>
      <Plus className="h-4 w-4" />
      Add Auth Wall
    </Button>
  )

  return (
    <div className="space-y-6">
      {embedded ? (
        <div className="flex justify-end">{addButton}</div>
      ) : (
        <PageHeader
          icon={HeaderIcon}
          title="Authentication Walls"
          description="Protect your proxy hosts with a login gate"
          actions={addButton}
        />
      )}

      {/* Auth Walls Grid */}
      {isLoading ? (
        <ContentSkeleton rows={3} />
      ) : loadError && authWalls.length === 0 ? (
        <LoadError
          what="auth walls"
          onRetry={() => {
            setIsLoading(true)
            fetchAuthWalls()
          }}
        />
      ) : (
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {authWalls.length === 0 ? (
          <div className="col-span-full rounded-xl border border-border bg-card p-12 text-center">
            <Key className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
            <p className="text-muted-foreground">No auth walls configured</p>
            <p className="text-sm text-muted-foreground mt-1">
              Click "Add Auth Wall" to create one
            </p>
          </div>
        ) : (
          authWalls.map((wall) => (
            <div key={wall.id} className="rounded-xl border border-border bg-card">
              <div className="p-4">
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center gap-3">
                    <div className="rounded-lg bg-primary/10 p-2">
                      <Shield className="h-5 w-5 text-primary" />
                    </div>
                    <div>
                      <h3 className="font-semibold">{wall.name}</h3>
                      <Badge variant="secondary" className="mt-1">
                        {wall.auth_type.toUpperCase()}
                      </Badge>
                      <div className="mt-1">
                        <UsedBy hosts={wall.proxy_hosts} />
                      </div>
                    </div>
                  </div>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button variant="ghost" size="icon" aria-label="Actions">
                        <MoreHorizontal className="h-4 w-4" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-40">
                      <DropdownMenuItem
                        onSelect={() => handleEditWall(wall)}
                        className="gap-2"
                      >
                        <Pencil className="h-4 w-4" />
                        Edit
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onSelect={() => handleViewSessions(wall)}
                        className="gap-2"
                      >
                        <MonitorSmartphone className="h-4 w-4" />
                        View Sessions
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onSelect={() => handleDeleteWall(wall)}
                        className="gap-2 text-red-600 dark:text-red-400 focus:text-red-500"
                      >
                        <Trash2 className="h-4 w-4" />
                        Delete
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                </div>

                {wall.oauth_open_to_anyone && <OpenWallWarning className="mb-3" />}

                <div className="flex items-center gap-4 text-sm text-muted-foreground mb-4">
                  <div className="flex items-center gap-1">
                    <Clock className="h-3.5 w-3.5" />
                    {Math.floor(wall.session_timeout / 60)} min
                  </div>
                  <div className="flex items-center gap-1">
                    <Users className="h-3.5 w-3.5" />
                    {wall.local_users?.length || 0} users
                  </div>
                </div>

                <div className="space-y-2 mt-3">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">Users</span>
                  </div>
                      {wall.local_users?.length === 0 ? (
                        <p className="text-xs text-muted-foreground text-center py-2">
                          No local users
                        </p>
                      ) : (
                        wall.local_users?.map((user) => (
                          <div
                            key={user.id}
                            className="flex items-center justify-between rounded-lg border border-border p-2"
                          >
                            <div className="flex items-center gap-2">
                              <User className="h-4 w-4 text-muted-foreground" />
                              <div>
                                <span className="text-sm">{user.username}</span>
                                <div className="flex items-center gap-1">
                                  {user.totp_enabled && (
                                    <Badge variant="secondary" className="text-[10px] px-1">
                                      <ShieldCheck className="h-2.5 w-2.5 mr-0.5" />
                                      2FA
                                    </Badge>
                                  )}
                                  {!user.is_active && (
                                    <Badge variant="destructive" className="text-[10px] px-1">
                                      Disabled
                                    </Badge>
                                  )}
                                </div>
                              </div>
                            </div>
                            <div className="flex items-center gap-1">
                              {!user.totp_enabled ? (
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7"
                                  onClick={() => handleSetupTotp(wall, user)}
                                  title="Enable 2FA"
                                >
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                </Button>
                              ) : (
                                <Button
                                  variant="ghost"
                                  size="icon"
                                  className="h-7 w-7 text-amber-700 dark:text-amber-400"
                                  onClick={() => handleDisableTotp(wall.id, user.id)}
                                  title="Disable 2FA"
                                >
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                </Button>
                              )}
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7"
                                onClick={() => handleToggleUserActive(wall.id, user)}
                              >
                                {user.is_active ? (
                                  <EyeOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Eye className="h-3.5 w-3.5" />
                                )}
                              </Button>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-red-600 dark:text-red-400"
                                onClick={() => handleDeleteUser(wall.id, user.id)}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          </div>
                        ))
                      )}
                      <Button
                        variant="outline"
                        size="sm"
                        className="w-full"
                        onClick={() => handleAddUser(wall)}
                      >
                        <Plus className="h-3.5 w-3.5 mr-1" />
                        Add User
                      </Button>
                    </div>
              </div>
            </div>
          ))
        )}
      </div>
      )}

      {/* Create/Edit Wall Dialog */}
      <Dialog open={showWallDialog} onOpenChange={setShowWallDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {editingWall ? 'Edit Auth Wall' : 'Add Auth Wall'}
            </DialogTitle>
            <DialogDescription>
              Configure authentication settings for protected resources
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleSubmitWall} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="wallName">Name</Label>
              <Input
                id="wallName"
                value={wallName}
                onChange={(e) => setWallName(e.target.value)}
                placeholder="My Auth Wall"
                required
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="authType">Authentication Type</Label>
              <Select value={wallAuthType} onValueChange={(v) => setWallAuthType(v as any)}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="basic">Local Auth (Username / Password)</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                {wallAuthType === 'basic' && 'Users authenticate with username and password'}
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="timeout">Session Timeout (seconds)</Label>
              <Input
                id="timeout"
                type="number"
                value={wallTimeout}
                onChange={(e) => setWallTimeout(parseInt(e.target.value) || 3600)}
                min={60}
              />
              <p className="text-xs text-muted-foreground">
                {Math.floor(wallTimeout / 60)} minutes / {Math.floor(wallTimeout / 3600)} hours
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="theme">Login Portal Theme</Label>
              <Select value={wallTheme} onValueChange={setWallTheme}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">Default (Ghostwire)</SelectItem>
                </SelectContent>
              </Select>
              <p className="text-xs text-muted-foreground">
                The theme used for the login portal. Additional themes can be added in the proxy container.
              </p>
            </div>

            <div className="space-y-2">
              <Label htmlFor="allowedEmails">Allowed emails</Label>
              <Textarea
                id="allowedEmails"
                value={wallAllowedEmails}
                onChange={(e) => setWallAllowedEmails(e.target.value)}
                placeholder={'alice@example.com\nbob@example.org'}
                rows={3}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="allowedDomains">Allowed email domains</Label>
              <Textarea
                id="allowedDomains"
                value={wallAllowedDomains}
                onChange={(e) => setWallAllowedDomains(e.target.value)}
                placeholder="example.com"
                rows={2}
              />
              <p className="text-xs text-muted-foreground">
                Who may sign in with Google or GitHub: one per line. A domain admits every verified address
                at exactly that domain (not its subdomains). Local users are not affected.
              </p>
            </div>

            {hasEnabledOAuthProvider(editingWall) &&
              parseList(wallAllowedEmails).length === 0 &&
              parseList(wallAllowedDomains).length === 0 && <OpenWallWarning />}

            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setShowWallDialog(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={isSubmitting}>
                {isSubmitting && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                {editingWall ? 'Save Changes' : 'Create'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Add User Dialog */}
      <Dialog open={showUserDialog} onOpenChange={setShowUserDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add Local User</DialogTitle>
            <DialogDescription>
              Add a user to {selectedWall?.name}
            </DialogDescription>
          </DialogHeader>

          <form onSubmit={handleSubmitUser} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="username">Username</Label>
              <Input
                id="username"
                value={userUsername}
                onChange={(e) => setUserUsername(e.target.value)}
                required
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                value={userPassword}
                onChange={(e) => setUserPassword(e.target.value)}
                required
                minLength={8}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="email">Email (optional)</Label>
              <Input
                id="email"
                type="email"
                value={userEmail}
                onChange={(e) => setUserEmail(e.target.value)}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="displayName">Display Name (optional)</Label>
              <Input
                id="displayName"
                value={userDisplayName}
                onChange={(e) => setUserDisplayName(e.target.value)}
              />
            </div>

            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setShowUserDialog(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={isSubmitting}>
                {isSubmitting && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                Add User
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Sessions Dialog */}
      <Dialog open={showSessionsDialog} onOpenChange={setShowSessionsDialog}>
        <DialogContent className="max-w-4xl">
          <DialogHeader>
            <DialogTitle>Active Sessions - {selectedWall?.name}</DialogTitle>
            <DialogDescription>
              View and manage active sessions for this auth wall
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="flex justify-end gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => selectedWall && fetchSessions(selectedWall.id)}
                disabled={loadingSessions}
              >
                <RefreshCw className={`h-4 w-4 mr-2 ${loadingSessions ? 'animate-spin' : ''}`} />
                Refresh
              </Button>
              <Button
                variant="destructive"
                size="sm"
                onClick={handleRevokeAllSessions}
                disabled={sessions.length === 0}
              >
                <XCircle className="h-4 w-4 mr-2" />
                Revoke All
              </Button>
            </div>

            {loadingSessions ? (
              <div className="flex justify-center py-8">
                <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
              </div>
            ) : sessions.length === 0 ? (
              <div className="text-center py-8 text-muted-foreground">
                No active sessions
              </div>
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>User</TableHead>
                    <TableHead>Provider</TableHead>
                    <TableHead>IP Address</TableHead>
                    <TableHead>Created</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead></TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sessions.map((session) => (
                    <TableRow key={session.id}>
                      <TableCell>
                        <div>
                          <div className="font-medium">{session.username}</div>
                          {session.email && (
                            <div className="text-xs text-muted-foreground">{session.email}</div>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">{session.user_type}</Badge>
                      </TableCell>
                      <TableCell className="font-mono text-xs">
                        {session.ip_address ? <IpAddress ip={session.ip_address} /> : '-'}
                      </TableCell>
                      <TableCell className="text-xs">
                        {formatDate(session.created_at)}
                      </TableCell>
                      <TableCell className="text-xs">
                        {formatDate(session.expires_at)}
                      </TableCell>
                      <TableCell>
                        {session.revoked ? (
                          <Badge variant="destructive">Revoked</Badge>
                        ) : new Date(session.expires_at) < new Date() ? (
                          <Badge variant="secondary">Expired</Badge>
                        ) : (
                          <Badge variant="default">Active</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        {!session.revoked && new Date(session.expires_at) >= new Date() && (
                          <Button
                            variant="ghost"
                            size="sm"
                            className="text-red-600 dark:text-red-400"
                            onClick={() => handleRevokeSession(session.id)}
                          >
                            Revoke
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>

          <DialogFooter>
            <Button variant="outline" onClick={() => setShowSessionsDialog(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* TOTP Setup Dialog */}
      <Dialog open={showTotpDialog} onOpenChange={setShowTotpDialog}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Enable Two-Factor Authentication</DialogTitle>
            <DialogDescription>
              Set up TOTP for {selectedUser?.username}
            </DialogDescription>
          </DialogHeader>

          {totpSetupData ? (
            <form onSubmit={handleVerifyTotp} className="space-y-4">
              <div className="text-center space-y-4">
                <p className="text-sm text-muted-foreground">
                  Scan this QR code with your authenticator app (Google Authenticator, Authy, etc.)
                </p>

                <div className="bg-white p-4 rounded-lg inline-block">
                  <Image
                    src={`https://api.qrserver.com/v1/create-qr-code/?size=200x200&data=${encodeURIComponent(totpSetupData.provisioning_uri)}`}
                    alt="TOTP QR Code"
                    width={192}
                    height={192}
                    className="w-48 h-48"
                    unoptimized
                  />
                </div>

                <div className="space-y-2">
                  <Label>Manual entry code:</Label>
                  <div className="flex items-center gap-2 justify-center">
                    <code className="bg-muted px-3 py-1 rounded text-sm font-mono">
                      {totpSetupData.secret}
                    </code>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() => navigator.clipboard.writeText(totpSetupData.secret)}
                    >
                      <Copy className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              </div>

              <div className="space-y-2">
                <Label htmlFor="totpCode">Enter verification code</Label>
                <Input
                  id="totpCode"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value)}
                  placeholder="000000"
                  className="text-center text-2xl font-mono tracking-widest"
                  maxLength={6}
                  required
                />
              </div>

              <details className="text-sm">
                <summary className="cursor-pointer text-muted-foreground">
                  View backup codes
                </summary>
                <div className="mt-2 p-3 bg-muted rounded-lg">
                  <p className="text-xs text-muted-foreground mb-2">
                    Save these backup codes in a secure place. Each code can only be used once.
                  </p>
                  <div className="grid grid-cols-2 gap-1 font-mono text-xs">
                    {totpSetupData.backup_codes.map((code, i) => (
                      <div key={i}>{code}</div>
                    ))}
                  </div>
                </div>
              </details>

              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}

              <DialogFooter>
                <Button type="button" variant="outline" onClick={() => setShowTotpDialog(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={isSubmitting || totpCode.length !== 6}>
                  {isSubmitting && <Loader2 className="h-4 w-4 mr-2 animate-spin" />}
                  Verify & Enable
                </Button>
              </DialogFooter>
            </form>
          ) : error ? (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          ) : (
            <div className="flex justify-center py-8">
              <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          )}
        </DialogContent>
      </Dialog>

    </div>
  )
}
