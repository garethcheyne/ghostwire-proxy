'use client'

import { useQuery } from '@tanstack/react-query'
import { ShieldAlert } from 'lucide-react'
import api from '@/lib/api'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'

/** A Cloudflare firewall's scanner-probe settings (backend: app.core.probe_paths). */
export interface ProbeSettingsValue {
  probe_block: boolean
  probe_paths: string
  learn_edge_blocks: boolean
}

interface BuiltinProbePaths {
  contains: string[]
  prefixes: string[]
  exact: string[]
}

function useBuiltinProbePaths(enabled: boolean) {
  return useQuery({
    queryKey: ['firewalls', 'probe-paths'],
    queryFn: async () => (await api.get<BuiltinProbePaths>('/api/firewalls/probe-paths')).data,
    staleTime: Infinity,
    enabled,
  })
}

/** The probe-path part of the Cloudflare connector form. */
export function ProbeSettings({
  value,
  onChange,
}: {
  value: ProbeSettingsValue
  onChange: (value: ProbeSettingsValue) => void
}) {
  const { data: builtin } = useBuiltinProbePaths(value.probe_block)
  const builtinPaths = builtin
    ? [...builtin.contains.map((p) => `*${p}`), ...builtin.prefixes, ...builtin.exact]
    : []

  return (
    <div className="space-y-4 rounded-lg border border-border p-4">
      <div className="flex items-start justify-between gap-4">
        <div className="space-y-1">
          <span className="flex items-center gap-2 text-sm font-medium">
            <ShieldAlert className="h-4 w-4 text-brand" />
            Block scanner probes at Cloudflare
          </span>
          <p className="text-xs text-muted-foreground">
            The &quot;Ghostwire Block&quot; rule also blocks paths no site serves (.env files, .git folders, database
            dumps) for every site in your zones, so scanners hunting for leaked secrets never reach this server.
          </p>
        </div>
        <Switch
          checked={value.probe_block}
          onCheckedChange={(on) => onChange({ ...value, probe_block: on })}
          aria-label="Block scanner probes at Cloudflare"
        />
      </div>

      {value.probe_block && (
        <>
          {builtinPaths.length > 0 && (
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer select-none">Built-in paths ({builtinPaths.length})</summary>
              <p className="mt-2 font-mono leading-relaxed break-words">{builtinPaths.join('  ')}</p>
            </details>
          )}

          <div className="space-y-2">
            <Label htmlFor="probe-paths">Extra paths (optional)</Label>
            <Textarea
              id="probe-paths"
              value={value.probe_paths}
              onChange={(e) => onChange({ ...value, probe_paths: e.target.value })}
              placeholder={'/wp-admin/\n/xmlrpc.php\n*/.bak'}
              rows={4}
              className="font-mono text-xs"
            />
            <p className="text-xs text-muted-foreground">
              One per line, for paths none of your sites use: <span className="font-mono">/wp-admin/</span> blocks
              everything under it, <span className="font-mono">*/.bak</span> anywhere in a path, anything else that
              exact path. Only add WordPress or admin paths if no site behind Cloudflare needs them.
            </p>
          </div>

          <div className="flex items-start justify-between gap-4 border-l pl-4">
            <div className="space-y-1">
              <span className="block text-sm font-medium">Ban the scanners Cloudflare blocks</span>
              <p className="text-xs text-muted-foreground">
                Every 5 minutes, read Cloudflare&apos;s blocks of these paths and record them as threats, so the IPs
                are scored and banned like any other attacker. Needs Zone → Analytics → Read on the token.
              </p>
            </div>
            <Switch
              checked={value.learn_edge_blocks}
              onCheckedChange={(on) => onChange({ ...value, learn_edge_blocks: on })}
              aria-label="Ban the scanners Cloudflare blocks"
            />
          </div>
        </>
      )}
    </div>
  )
}
