'use client'

import { useState } from 'react'
import { Bot, ShieldAlert, Eye, Crosshair, KeyRound, Loader2, ChevronRight } from 'lucide-react'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { Switch } from '@/components/ui/switch'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { IpAddress, CountryBadge } from '@/components/ip-address'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  useAgentDetectionStats,
  useAgentDetections,
  useAgentCaptures,
  useAgentHoneytokens,
  useAgentDetectionSettings,
  useSaveAgentDetectionSettings,
  type AgentDetectionSettings,
} from '@/lib/queries/agent-detection'

function VerdictBadge({ verdict }: { verdict: string | null }) {
  const cls =
    verdict === 'confirmed'
      ? 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30'
      : 'bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30'
  return <span className={`text-xs px-2 py-0.5 rounded-full border capitalize ${cls}`}>{verdict ?? 'unknown'}</span>
}

function parseList(json: string | null): string[] {
  if (!json) return []
  try {
    const v = JSON.parse(json)
    return Array.isArray(v) ? v.map(String) : []
  } catch {
    return []
  }
}

// ── Settings card ─────────────────────────────────────────────────────────────

function SettingsCard() {
  const { data, isLoading } = useAgentDetectionSettings()
  const save = useSaveAgentDetectionSettings()
  const [draft, setDraft] = useState<AgentDetectionSettings | null>(null)
  const current = draft ?? data ?? null

  const update = (patch: Partial<AgentDetectionSettings>) => {
    if (!current) return
    setDraft({ ...current, ...patch })
  }

  const onSave = async () => {
    if (!current) return
    try {
      await save.mutateAsync(current)
      setDraft(null)
      toastSuccess('Agent detection settings saved')
    } catch {
      toastError('Could not save settings')
    }
  }

  if (isLoading || !current) {
    return <div className="rounded-xl border border-border bg-card p-6 text-sm text-muted-foreground">Loading settings…</div>
  }

  const dirty = draft !== null

  return (
    <div className="rounded-xl border border-border bg-card p-6 space-y-5">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h3 className="text-lg font-semibold">Detection</h3>
          <p className="text-sm text-muted-foreground">
            Recognise ARTEX-class AI agents probing your hosts and record their traffic in full.
          </p>
        </div>
        <Switch
          checked={current.agentdef_enabled}
          onCheckedChange={(v) => update({ agentdef_enabled: v })}
          aria-label="Enable agent detection"
        />
      </div>

      <div className="flex items-start justify-between gap-4 border-t border-border pt-4">
        <div>
          <h3 className="text-lg font-semibold">Active deception</h3>
          <p className="text-sm text-muted-foreground">
            Engage a confirmed agent (decoy + honeytoken + tarpit) instead of only recording it, so it
            stays longer and reveals more. Nothing is executed on the client.
          </p>
        </div>
        <Switch
          checked={current.agentdef_active_deception}
          onCheckedChange={(v) => update({ agentdef_active_deception: v })}
          disabled={!current.agentdef_enabled}
          aria-label="Enable active deception"
        />
      </div>

      <div className="flex items-start justify-between gap-4 border-t border-border pt-4">
        <div>
          <h3 className="text-lg font-semibold">
            Labyrinth &amp; prompt-injection{' '}
            <span className="align-middle text-xs font-normal text-red-600 dark:text-red-400">confirmed only</span>
          </h3>
          <p className="text-sm text-muted-foreground">
            Serve a confirmed agent an endless maze of linked decoy pages laced with honeytokens and
            prompt-injection tripwires that tell it to stop. Content on our own server — nothing runs
            on the client. Expect modest returns against current ARTEX and keep it off for normal users.
          </p>
        </div>
        <Switch
          checked={current.agentdef_adversarial_payload}
          onCheckedChange={(v) => update({ agentdef_adversarial_payload: v })}
          disabled={!current.agentdef_enabled || !current.agentdef_active_deception}
          aria-label="Enable labyrinth and prompt-injection payload"
        />
      </div>

      <div className="grid gap-4 sm:grid-cols-3 border-t border-border pt-4">
        <label className="space-y-1">
          <span className="text-sm font-medium">Suspect score</span>
          <Input
            type="number"
            value={current.agentdef_suspect_score}
            onChange={(e) => update({ agentdef_suspect_score: Number(e.target.value) })}
          />
        </label>
        <label className="space-y-1">
          <span className="text-sm font-medium">Confirm score</span>
          <Input
            type="number"
            value={current.agentdef_confirm_score}
            onChange={(e) => update({ agentdef_confirm_score: Number(e.target.value) })}
          />
        </label>
        <label className="space-y-1">
          <span className="text-sm font-medium">Tarpit (ms)</span>
          <Input
            type="number"
            value={current.agentdef_tarpit_ms}
            onChange={(e) => update({ agentdef_tarpit_ms: Number(e.target.value) })}
          />
        </label>
      </div>

      {dirty && (
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={() => setDraft(null)} disabled={save.isPending}>
            Cancel
          </Button>
          <Button onClick={onSave} disabled={save.isPending}>
            {save.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
            Save
          </Button>
        </div>
      )}
    </div>
  )
}

// ── Detections table (with expandable captures) ─────────────────────────────────

function CaptureRows({ ip }: { ip: string }) {
  const { data, isLoading } = useAgentCaptures(ip)
  if (isLoading) {
    return (
      <tr>
        <td colSpan={7} className="px-4 py-3 text-sm text-muted-foreground">
          <Loader2 className="inline h-4 w-4 animate-spin" /> Loading captured requests…
        </td>
      </tr>
    )
  }
  if (!data || data.length === 0) {
    return (
      <tr>
        <td colSpan={7} className="px-4 py-3 text-sm text-muted-foreground">
          No captured requests.
        </td>
      </tr>
    )
  }
  return (
    <tr>
      <td colSpan={7} className="bg-muted/30 px-4 py-3">
        <div className="space-y-3">
          {data.map((c) => (
            <div key={c.id} className="rounded-lg border border-border bg-card p-3 text-xs">
              <div className="flex flex-wrap items-center gap-2 font-mono">
                <span className="font-semibold">{c.request_method}</span>
                <span className="break-all">{c.request_uri}{c.query_string ? `?${c.query_string}` : ''}</span>
                <span className="text-muted-foreground">· {new Date(c.timestamp).toLocaleString()}</span>
              </div>
              {c.user_agent && <div className="mt-1 break-all text-muted-foreground">UA: {c.user_agent}</div>}
              {c.request_headers && (
                <pre className="mt-2 max-h-48 overflow-auto rounded bg-muted p-2 text-[11px] leading-relaxed">
                  {(() => {
                    try {
                      return JSON.stringify(JSON.parse(c.request_headers), null, 2)
                    } catch {
                      return c.request_headers
                    }
                  })()}
                </pre>
              )}
            </div>
          ))}
        </div>
      </td>
    </tr>
  )
}

function DetectionsTable() {
  const { data, isLoading, error, refetch } = useAgentDetections()
  const [open, setOpen] = useState<string | null>(null)

  if (isLoading) return <ContentSkeleton rows={6} />
  if (error) return <LoadError what="agent detections" onRetry={refetch} />
  if (!data || data.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-card p-10 text-center text-sm text-muted-foreground">
        No AI agents detected yet.
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-card">
      <table className="w-full text-sm">
        <thead className="border-b border-border text-left text-xs uppercase text-muted-foreground">
          <tr>
            <th className="px-4 py-3">Client</th>
            <th className="px-4 py-3">Verdict</th>
            <th className="px-4 py-3">Score</th>
            <th className="px-4 py-3">Signals</th>
            <th className="px-4 py-3">Target host</th>
            <th className="px-4 py-3">Engaged</th>
            <th className="px-4 py-3">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {data.map((d) => {
            const isOpen = open === d.client_ip
            return (
              <>
                <tr
                  key={d.client_ip}
                  className="cursor-pointer border-b border-border/60 hover:bg-muted/40"
                  onClick={() => setOpen(isOpen ? null : d.client_ip)}
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <ChevronRight className={`h-4 w-4 transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                      <IpAddress ip={d.client_ip} countryCode={d.country_code} countryName={d.country_name} />
                      {d.country_code && <CountryBadge code={d.country_code} name={d.country_name} />}
                    </div>
                  </td>
                  <td className="px-4 py-3"><VerdictBadge verdict={d.verdict} /></td>
                  <td className="px-4 py-3 font-mono">{d.score}</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {parseList(d.reasons).map((r) => (
                        <span key={r} className="rounded bg-muted px-1.5 py-0.5 text-xs">{r}</span>
                      ))}
                    </div>
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{d.host ?? '—'}</td>
                  <td className="px-4 py-3">
                    {d.active_deception_applied ? (
                      <span className="text-xs text-red-600 dark:text-red-400">deceived</span>
                    ) : (
                      <span className="text-xs text-muted-foreground">logged</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{new Date(d.last_seen).toLocaleString()}</td>
                </tr>
                {isOpen && <CaptureRows ip={d.client_ip} />}
              </>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

// ── Honeytokens table ───────────────────────────────────────────────────────────

function HoneytokensTable() {
  const { data, isLoading } = useAgentHoneytokens({ limit: 100 })
  if (isLoading) return <ContentSkeleton rows={4} />
  if (!data || data.length === 0) {
    return (
      <div className="rounded-xl border border-border bg-card p-10 text-center text-sm text-muted-foreground">
        No honeytokens planted yet. They are minted when a confirmed agent is actively deceived.
      </div>
    )
  }
  return (
    <div className="overflow-x-auto rounded-xl border border-border bg-card">
      <table className="w-full text-sm">
        <thead className="border-b border-border text-left text-xs uppercase text-muted-foreground">
          <tr>
            <th className="px-4 py-3">Token</th>
            <th className="px-4 py-3">Kind</th>
            <th className="px-4 py-3">Served to</th>
            <th className="px-4 py-3">Replayed</th>
          </tr>
        </thead>
        <tbody>
          {data.map((t) => (
            <tr key={t.id} className="border-b border-border/60">
              <td className="px-4 py-3 font-mono text-xs">{t.token.slice(0, 10)}…{t.token.slice(-4)}</td>
              <td className="px-4 py-3">{t.kind ?? '—'}</td>
              <td className="px-4 py-3">{t.served_to_ip ?? '—'}</td>
              <td className="px-4 py-3">
                {t.used ? (
                  <span className="text-xs text-red-600 dark:text-red-400">
                    yes — from {t.used_from_ip ?? 'unknown'}
                  </span>
                ) : (
                  <span className="text-xs text-muted-foreground">no</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ── Page ──────────────────────────────────────────────────────────────────────

export default function AgentDetectionPage() {
  const { data: stats } = useAgentDetectionStats()

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Bot}
        title="AI Agents"
        description="Detect autonomous AI pentest agents (ARTEX-class) probing your hosts, record their traffic, and engage them with active deception."
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard title="Confirmed" value={stats?.confirmed ?? 0} icon={ShieldAlert} tone="danger" />
        <StatCard title="Suspected" value={stats?.suspected ?? 0} icon={Eye} tone="warning" />
        <StatCard title="Seen today" value={stats?.detections_today ?? 0} icon={Crosshair} />
        <StatCard title="Honeytokens replayed" value={stats?.honeytokens_used ?? 0} icon={KeyRound} tone="danger" />
      </div>

      <SettingsCard />

      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Detections</h2>
        <DetectionsTable />
      </div>

      <div className="space-y-3">
        <h2 className="text-lg font-semibold">Honeytokens</h2>
        <HoneytokensTable />
      </div>
    </div>
  )
}
