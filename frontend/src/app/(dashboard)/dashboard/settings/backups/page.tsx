'use client'

import { useState, useRef } from 'react'
import { Modal, ModalBody } from '@/components/ui/modal'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { usePageData } from '@/lib/use-page-data'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  Archive,
  Download,
  Upload,
  Trash2,
  RotateCcw,
  RefreshCw,
  Plus,
  Settings,
  Clock,
  HardDrive,
  Database,
  Shield,
  FileText,
  Activity,
  CheckCircle,
  XCircle,
  Loader2,
} from 'lucide-react'
import api from '@/lib/api'
import { signOutAndRedirect } from '@/lib/session'
import { useConfirm } from '@/components/confirm-dialog'
import { PageHeader } from '@/components/page-header'
import { DatabaseBackup as HeaderIcon } from 'lucide-react'

interface Backup {
  id: string
  filename: string
  file_size: number
  backup_type: 'manual' | 'scheduled' | 'uploaded'
  includes_database: boolean
  includes_certificates: boolean
  includes_letsencrypt: boolean
  includes_configs: boolean
  includes_traffic_logs: boolean
  status: 'pending' | 'in_progress' | 'completed' | 'failed'
  error_message?: string
  created_at: string
  completed_at?: string
}

interface BackupSettings {
  auto_backup_enabled: boolean
  schedule_cron: string
  retention_days: number
  retention_count: number
  include_traffic_logs: boolean
  encryption_enabled: boolean
}

export default function BackupsPage() {
  const [backups, setBackups] = useState<Backup[]>([])
  const [settings, setSettings] = useState<BackupSettings | null>(null)
  const [isLoading, setIsLoading] = useState(true)
  const [isCreating, setIsCreating] = useState(false)
  const [isRestoring, setIsRestoring] = useState(false)
  const [loadError, setLoadError] = useState(false)

  // Create backup options
  const [showCreateDialog, setShowCreateDialog] = useState(false)
  const [includeDatabase, setIncludeDatabase] = useState(true)
  const [includeCertificates, setIncludeCertificates] = useState(true)
  const [includeLetsencrypt, setIncludeLetsencrypt] = useState(true)
  const [includeConfigs, setIncludeConfigs] = useState(true)
  const [includeTrafficLogs, setIncludeTrafficLogs] = useState(false)

  // Restore dialog
  const [showRestoreDialog, setShowRestoreDialog] = useState(false)
  const [restoreBackupId, setRestoreBackupId] = useState<string | null>(null)
  const [restoreOptions, setRestoreOptions] = useState({
    restore_database: true,
    restore_certificates: true,
    restore_letsencrypt: true,
    restore_configs: true,
  })

  // Settings dialog
  const [showSettingsDialog, setShowSettingsDialog] = useState(false)
  const [editedSettings, setEditedSettings] = useState<BackupSettings | null>(null)
  const [isSavingSettings, setIsSavingSettings] = useState(false)

  // Upload state
  const [isUploading, setIsUploading] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const confirm = useConfirm()

  const fetchBackups = async () => {
    try {
      const response = await api.get('/api/backups')
      setBackups(response.data.backups)
      setLoadError(false)
    } catch (err: any) {
      console.error('Failed to fetch backups:', err)
      setLoadError(true)
    } finally {
      setIsLoading(false)
    }
  }

  const fetchSettings = async () => {
    try {
      const response = await api.get('/api/backups/settings/current')
      setSettings(response.data)
    } catch (err) {
      console.error('Failed to fetch settings:', err)
    }
  }

  usePageData(() => { fetchBackups(); fetchSettings() })

  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i]
  }

  const formatDate = (dateStr: string) => {
    return new Date(dateStr).toLocaleString()
  }

  const handleCreateBackup = async () => {
    setIsCreating(true)

    try {
      const response = await api.post('/api/backups', {
        include_database: includeDatabase,
        include_certificates: includeCertificates,
        include_letsencrypt: includeLetsencrypt,
        include_configs: includeConfigs,
        include_traffic_logs: includeTrafficLogs,
      })

      toastSuccess('Backup created')
      setShowCreateDialog(false)
      fetchBackups()
    } catch (err: any) {
      toastError(err.response?.data?.detail || 'Failed to create backup')
    } finally {
      setIsCreating(false)
    }
  }

  const handleDownload = async (backup: Backup) => {
    try {
      const response = await api.get(`/api/backups/${backup.id}/download`, {
        responseType: 'blob',
      })

      const url = window.URL.createObjectURL(new Blob([response.data]))
      const link = document.createElement('a')
      link.href = url
      link.setAttribute('download', backup.filename)
      document.body.appendChild(link)
      link.click()
      link.remove()
    } catch (err: any) {
      toastError('Failed to download backup')
    }
  }

  const handleDelete = async (backup: Backup) => {
    if (!(await confirm({ description: `Are you sure you want to delete backup "${backup.filename}"?`, variant: 'destructive' }))) return

    try {
      await api.delete(`/api/backups/${backup.id}`)
      toastSuccess('Backup deleted')
      fetchBackups()
    } catch (err: any) {
      toastError(err.response?.data?.detail || 'Failed to delete backup')
    }
  }

  const handleRestore = async () => {
    if (!restoreBackupId) return

    if (!(await confirm({ description: 'WARNING: This will overwrite existing data. Are you sure you want to restore from this backup?', variant: 'destructive' }))) return

    setIsRestoring(true)

    try {
      const response = await api.post('/api/backups/restore', {
        backup_id: restoreBackupId,
        ...restoreOptions,
      })

      toastSuccess('Restore completed — logging out...')
      setShowRestoreDialog(false)

      // Database was replaced — existing tokens are invalid, force re-login
      setTimeout(() => {
        void signOutAndRedirect()
      }, 2000)
    } catch (err: any) {
      toastError(err.response?.data?.detail || 'Failed to restore backup')
    } finally {
      setIsRestoring(false)
    }
  }

  const handleSaveSettings = async () => {
    if (!editedSettings) return

    setIsSavingSettings(true)

    try {
      await api.put('/api/backups/settings/current', editedSettings)
      setSettings(editedSettings)
      toastSuccess('Backup settings saved')
      setShowSettingsDialog(false)
    } catch (err: any) {
      toastError(err.response?.data?.detail || 'Failed to save settings')
    } finally {
      setIsSavingSettings(false)
    }
  }

  const handleUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return

    if (!file.name.endsWith('.tar.gz') && !file.name.endsWith('.tgz')) {
      toastError('Please select a .tar.gz backup file')
      return
    }

    setIsUploading(true)

    try {
      const formData = new FormData()
      formData.append('file', file)

      await api.post('/api/backups/upload', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      })

      toastSuccess('Backup uploaded')
      fetchBackups()
    } catch (err: any) {
      toastError(err.response?.data?.detail || 'Failed to upload backup')
    } finally {
      setIsUploading(false)
      // Reset file input so same file can be selected again
      if (fileInputRef.current) {
        fileInputRef.current.value = ''
      }
    }
  }

  const getStatusIcon = (status: string) => {
    switch (status) {
      case 'completed':
        return <CheckCircle className="h-5 w-5 text-green-600 dark:text-green-400" />
      case 'failed':
        return <XCircle className="h-5 w-5 text-red-600 dark:text-red-400" />
      case 'in_progress':
        return <Loader2 className="h-5 w-5 text-blue-600 dark:text-blue-400 animate-spin" />
      default:
        return <Clock className="h-5 w-5 text-yellow-700 dark:text-yellow-400" />
    }
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <PageHeader
        icon={HeaderIcon}
        title="Backup & Restore"
        description="Create and manage backups of your Ghostwire Proxy configuration"
        actions={
          <>
            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileInputRef}
                type="file"
                accept=".tar.gz,.tgz"
                onChange={handleUpload}
                className="hidden"
              />
              <Button
                variant="outline"
                size="lg"
                onClick={() => fileInputRef.current?.click()}
                disabled={isUploading}
              >
                {isUploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
                {isUploading ? 'Uploading...' : 'Upload Backup'}
              </Button>
              <Button
                variant="outline"
                size="lg"
                onClick={() => {
                  setEditedSettings(settings)
                  setShowSettingsDialog(true)
                }}
                disabled={!settings}
              >
                <Settings className="h-4 w-4" />
                Settings
              </Button>
              <Button
                size="lg"
                onClick={() => setShowCreateDialog(true)}
                disabled={isLoading || loadError}
              >
                <Plus className="h-4 w-4" />
                Create Backup
              </Button>
            </div>
          </>
        }
      />

      {isLoading && <ContentSkeleton rows={4} />}

      {!isLoading && loadError && <LoadError what="backups" onRetry={() => { fetchBackups(); fetchSettings() }} />}

      {/* Settings Summary */}
      {settings && (
        <div className="rounded-xl border border-border bg-card p-4">
          <div className="flex items-center gap-4 flex-wrap">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-muted-foreground" />
              <span className="text-sm">
                Auto Backup:{' '}
                <span className={settings.auto_backup_enabled ? 'text-green-600 dark:text-green-400' : 'text-muted-foreground'}>
                  {settings.auto_backup_enabled ? 'Enabled' : 'Disabled'}
                </span>
              </span>
            </div>
            <div className="text-muted-foreground">|</div>
            <div className="text-sm text-muted-foreground">
              Schedule: {settings.schedule_cron}
            </div>
            <div className="text-muted-foreground">|</div>
            <div className="text-sm text-muted-foreground">
              Retention: {settings.retention_days} days / {settings.retention_count} backups
            </div>
          </div>
        </div>
      )}

      {/* Backups List */}
      {isLoading || loadError ? null : backups.length === 0 ? (
        <div className="rounded-xl border border-border bg-card p-12 text-center">
          <Archive className="mx-auto h-12 w-12 mb-4 text-muted-foreground opacity-50" />
          <p className="text-muted-foreground">No backups yet</p>
          <p className="text-sm text-muted-foreground mt-1">
            Create your first backup to protect your configuration
          </p>
        </div>
      ) : (
        <div className="rounded-xl border border-border bg-card overflow-hidden">
          {/* Inner scroller: the rounded wrapper clips, so without this the
              table is cut off on narrow screens instead of scrolling. */}
          <div className="overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr className="border-b border-border bg-muted/50">
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  <span className="max-sm:sr-only">Status</span>
                </th>
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  Backup
                </th>
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                  Size
                </th>
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                  Type
                </th>
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                  Includes
                </th>
                <th className="px-2 py-3 sm:px-4 text-left text-xs font-medium uppercase tracking-wider text-muted-foreground hidden md:table-cell">
                  Date
                </th>
                <th className="px-2 py-3 sm:px-4 text-right text-xs font-medium uppercase tracking-wider text-muted-foreground">
                  <span className="max-sm:sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {backups.map((backup) => (
                <tr key={backup.id} className="hover:bg-muted/50">
                  <td className="px-2 py-3 sm:px-4">
                    {getStatusIcon(backup.status)}
                  </td>
                  <td className="px-2 py-3 sm:px-4">
                    <span className="font-mono text-sm break-all">{backup.filename}</span>
                    {/* Phones: the date sits under the file name (its own column is hidden below md). */}
                    <div className="text-xs text-muted-foreground md:hidden">{formatDate(backup.created_at)}</div>
                  </td>
                  <td className="px-2 py-3 sm:px-4 text-sm hidden md:table-cell">
                    {formatBytes(backup.file_size)}
                  </td>
                  <td className="px-2 py-3 sm:px-4 hidden md:table-cell">
                    <span className={`inline-flex px-2 py-0.5 rounded text-xs font-medium ${
                      backup.backup_type === 'scheduled'
                        ? 'bg-blue-500/10 text-blue-600 dark:text-blue-400'
                        : backup.backup_type === 'uploaded'
                        ? 'bg-orange-500/10 text-orange-700 dark:text-orange-400'
                        : 'bg-purple-500/10 text-brand-2'
                    }`}>
                      {backup.backup_type}
                    </span>
                  </td>
                  <td className="px-2 py-3 sm:px-4 hidden md:table-cell">
                    <div className="flex items-center gap-1">
                      {backup.includes_database && (
                        <span title="Database" className="p-1 rounded bg-muted">
                          <Database className="h-3 w-3" />
                        </span>
                      )}
                      {backup.includes_certificates && (
                        <span title="Certificates" className="p-1 rounded bg-muted">
                          <Shield className="h-3 w-3" />
                        </span>
                      )}
                      {backup.includes_configs && (
                        <span title="Configs" className="p-1 rounded bg-muted">
                          <FileText className="h-3 w-3" />
                        </span>
                      )}
                      {backup.includes_traffic_logs && (
                        <span title="Traffic Logs" className="p-1 rounded bg-muted">
                          <Activity className="h-3 w-3" />
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-2 py-3 sm:px-4 text-sm text-muted-foreground hidden md:table-cell">
                    {formatDate(backup.created_at)}
                  </td>
                  <td className="px-2 py-3 sm:px-4 text-right">
                    <div className="flex items-center justify-end gap-1">
                      {backup.status === 'completed' && (
                        <>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => handleDownload(backup)}
                            title="Download"
                            aria-label="Download"
                          >
                            <Download className="h-4 w-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            onClick={() => {
                              setRestoreBackupId(backup.id)
                              setShowRestoreDialog(true)
                            }}
                            title="Restore"
                            aria-label="Restore"
                          >
                            <RotateCcw className="h-4 w-4" />
                          </Button>
                        </>
                      )}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        onClick={() => handleDelete(backup)}
                        className="text-red-600 hover:text-red-600 dark:text-red-400"
                        title="Delete"
                        aria-label="Delete"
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
        </div>
      )}

      {/* Create Backup Dialog */}
      <Modal
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        size="md"
        srTitle="Backups — Create"
      >
        <ModalBody className="p-0">
            <div className="border-b border-border p-6">
              <h2 className="text-xl font-semibold">Create Backup</h2>
              <p className="text-sm text-muted-foreground mt-1">
                Select what to include in the backup
              </p>
            </div>

            <div className="p-6 space-y-4">
              <label className="flex items-center justify-between cursor-pointer">
                <div className="flex items-center gap-2">
                  <Database className="h-4 w-4 text-muted-foreground" />
                  <span>Database</span>
                </div>
                <Checkbox
                  checked={includeDatabase}
                  onCheckedChange={(checked) => setIncludeDatabase(checked === true)}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-muted-foreground" />
                  <span>SSL Certificates</span>
                </div>
                <Checkbox
                  checked={includeCertificates}
                  onCheckedChange={(checked) => setIncludeCertificates(checked === true)}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <div className="flex items-center gap-2">
                  <Shield className="h-4 w-4 text-muted-foreground" />
                  <span>Let's Encrypt Data</span>
                </div>
                <Checkbox
                  checked={includeLetsencrypt}
                  onCheckedChange={(checked) => setIncludeLetsencrypt(checked === true)}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <div className="flex items-center gap-2">
                  <FileText className="h-4 w-4 text-muted-foreground" />
                  <span>Nginx Configs</span>
                </div>
                <Checkbox
                  checked={includeConfigs}
                  onCheckedChange={(checked) => setIncludeConfigs(checked === true)}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <div className="flex items-center gap-2">
                  <Activity className="h-4 w-4 text-muted-foreground" />
                  <div>
                    <span>Traffic Logs</span>
                    <p className="text-xs text-muted-foreground">Warning: Can be large!</p>
                  </div>
                </div>
                <Checkbox
                  checked={includeTrafficLogs}
                  onCheckedChange={(checked) => setIncludeTrafficLogs(checked === true)}
                />
              </label>

              <div className="flex justify-end gap-3 pt-4 border-t border-border">
                <Button
                  variant="outline"
                  size="lg"
                  onClick={() => setShowCreateDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  onClick={handleCreateBackup}
                  disabled={isCreating}
                >
                  {isCreating && <Loader2 className="h-4 w-4 animate-spin" />}
                  Create Backup
                </Button>
              </div>
            </div>
        </ModalBody>
      </Modal>

      {/* Restore Dialog */}
      <Modal
        open={showRestoreDialog}
        onOpenChange={setShowRestoreDialog}
        size="md"
        srTitle="Backups — Restore"
      >
        <ModalBody className="p-0">
            <div className="border-b border-border p-6">
              <h2 className="text-xl font-semibold">Restore Backup</h2>
              <p className="text-sm text-destructive mt-1">
                Warning: This will overwrite existing data!
              </p>
            </div>

            <div className="p-6 space-y-4">
              <label className="flex items-center justify-between cursor-pointer">
                <span>Restore Database</span>
                <Checkbox
                  checked={restoreOptions.restore_database}
                  onCheckedChange={(checked) => setRestoreOptions({
                    ...restoreOptions,
                    restore_database: checked === true,
                  })}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <span>Restore Certificates</span>
                <Checkbox
                  checked={restoreOptions.restore_certificates}
                  onCheckedChange={(checked) => setRestoreOptions({
                    ...restoreOptions,
                    restore_certificates: checked === true,
                  })}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <span>Restore Let's Encrypt</span>
                <Checkbox
                  checked={restoreOptions.restore_letsencrypt}
                  onCheckedChange={(checked) => setRestoreOptions({
                    ...restoreOptions,
                    restore_letsencrypt: checked === true,
                  })}
                />
              </label>

              <label className="flex items-center justify-between cursor-pointer">
                <span>Restore Configs</span>
                <Checkbox
                  checked={restoreOptions.restore_configs}
                  onCheckedChange={(checked) => setRestoreOptions({
                    ...restoreOptions,
                    restore_configs: checked === true,
                  })}
                />
              </label>

              <div className="flex justify-end gap-3 pt-4 border-t border-border">
                <Button
                  variant="outline"
                  size="lg"
                  onClick={() => setShowRestoreDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  variant="destructive"
                  size="lg"
                  onClick={handleRestore}
                  disabled={isRestoring}
                >
                  {isRestoring && <Loader2 className="h-4 w-4 animate-spin" />}
                  Restore
                </Button>
              </div>
            </div>
        </ModalBody>
      </Modal>

      {/* Settings Dialog */}
      <Modal
        open={showSettingsDialog}
        onOpenChange={setShowSettingsDialog}
        size="lg"
        srTitle="Backups — Settings"
      >
        {editedSettings && (
          <ModalBody className="p-0">
            <div className="border-b border-border p-6">
              <h2 className="text-xl font-semibold">Backup Settings</h2>
            </div>

            <div className="p-6 space-y-4">
              <label className="flex items-center justify-between cursor-pointer">
                <div>
                  <span className="font-medium">Automatic Backups</span>
                  <p className="text-xs text-muted-foreground">Run backups on schedule</p>
                </div>
                <Checkbox
                  checked={editedSettings.auto_backup_enabled}
                  onCheckedChange={(checked) => setEditedSettings({
                    ...editedSettings,
                    auto_backup_enabled: checked === true,
                  })}
                />
              </label>

              <div>
                <label className="block text-sm font-medium mb-2">Schedule (Cron)</label>
                <input
                  type="text"
                  value={editedSettings.schedule_cron}
                  onChange={(e) => setEditedSettings({
                    ...editedSettings,
                    schedule_cron: e.target.value,
                  })}
                  className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                  placeholder="0 2 * * *"
                />
                <p className="mt-1 text-xs text-muted-foreground">
                  Default: 0 2 * * * (daily at 2 AM)
                </p>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium mb-2">Retention Days</label>
                  <input
                    type="number"
                    value={editedSettings.retention_days}
                    onChange={(e) => setEditedSettings({
                      ...editedSettings,
                      retention_days: parseInt(e.target.value) || 30,
                    })}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                    min={1}
                    max={365}
                  />
                </div>
                <div>
                  <label className="block text-sm font-medium mb-2">Min Backups</label>
                  <input
                    type="number"
                    value={editedSettings.retention_count}
                    onChange={(e) => setEditedSettings({
                      ...editedSettings,
                      retention_count: parseInt(e.target.value) || 10,
                    })}
                    className="w-full px-4 py-2 rounded-lg border border-input bg-background"
                    min={1}
                    max={100}
                  />
                </div>
              </div>

              <label className="flex items-center justify-between cursor-pointer">
                <div>
                  <span className="font-medium">Include Traffic Logs</span>
                  <p className="text-xs text-muted-foreground">Warning: Significantly increases backup size</p>
                </div>
                <Checkbox
                  checked={editedSettings.include_traffic_logs}
                  onCheckedChange={(checked) => setEditedSettings({
                    ...editedSettings,
                    include_traffic_logs: checked === true,
                  })}
                />
              </label>

              <div className="flex justify-end gap-3 pt-4 border-t border-border">
                <Button
                  variant="outline"
                  size="lg"
                  onClick={() => setShowSettingsDialog(false)}
                >
                  Cancel
                </Button>
                <Button
                  size="lg"
                  onClick={handleSaveSettings}
                  disabled={isSavingSettings}
                >
                  {isSavingSettings && <Loader2 className="h-4 w-4 animate-spin" />}
                  Save Settings
                </Button>
              </div>
            </div>
          </ModalBody>
        )}
      </Modal>
    </div>
  )
}
