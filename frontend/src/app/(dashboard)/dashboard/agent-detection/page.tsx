'use client'

import { Fragment, useState } from 'react'
import { Bot, ShieldAlert, Eye, Crosshair, KeyRound, Loader2, ChevronRight } from 'lucide-react'
import { PageHeader } from '@/components/page-header'
import { StatCard } from '@/components/stat-card'
import { Switch } from '@/components/ui/switch'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Button } from '@/components/ui/button'
import { ContentSkeleton, LoadError } from '@/components/load-state'
import { IpAddress } from '@/components/ip-address'
import { toastSuccess, toastError } from '@/lib/toast'
import {
  useAgentDetectionStats,
  useAgentDetections,
  useAgentCaptures,
  useAgentHoneytokens,
  useAgentDetectionSettings,
  useSaveAgentDetectionSettings,
  type AgentDetectionSettings,
  type AutobanAction,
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

/** On a phone an IPv6 address may wrap anywhere; IPv4 ones are short enough to stay whole. */
function ipWrap(ip: string): string | undefined {
  return ip.includes(':') ? 'max-md:break-all' : undefined
}

function SignalChips({ reasons }: { reasons: string | null }) {
  return (
    <div className="flex flex-wrap gap-1">
      {parseList(reasons).map((r) => (
        <span key={r} className="rounded bg-muted px-1.5 py-0.5 text-xs">{r}</span>
      ))}
    </div>
  )
}

function EngagedLabel({ applied }: { applied: boolean }) {
  return applied ? (
    <span className="text-xs text-red-600 dark:text-red-400">deceived</span>
  ) : (
    <span className="text-xs text-muted-foreground">logged</span>
  )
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
    } catch (e) {
      // The API names the problem (e.g. an allowlist entry that isn't an IP or range).
      const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
      toastError(typeof detail === 'string' ? detail : 'Could not save settings')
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
            Labyrinth{' '}
            <span className="align-middle text-xs font-normal text-red-600 dark:text-red-400">confirmed only</span>
          </h3>
          <p className="text-sm text-muted-foreground">
            Serve a confirmed agent an endless maze of linked pages that look like a leaked config,
            carrying honeytokens it is caught replaying. The pages say nothing to the agent: it is kept
            busy, not told to stop. Content on our own server — nothing runs on the client.
          </p>
        </div>
        <Switch
          checked={current.agentdef_adversarial_payload}
          onCheckedChange={(v) => update({ agentdef_adversarial_payload: v })}
          disabled={!current.agentdef_enabled || !current.agentdef_active_deception}
          aria-label="Enable the labyrinth"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3 border-t border-border pt-4">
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

      <div className="space-y-4 border-t border-border pt-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h3 className="text-lg font-semibold">Auto-ban</h3>
            <p className="text-sm text-muted-foreground">
              Ban an agent once it reaches the ban score and has been watched for the observation window
              (so deception finishes capturing it first). The ban applies on every host. LAN and private
              addresses are never banned — LAN clients reach the proxy as your router&apos;s address.
            </p>
          </div>
          <Switch
            checked={current.agentdef_autoban_enabled}
            onCheckedChange={(v) => update({ agentdef_autoban_enabled: v })}
            disabled={!current.agentdef_enabled}
            aria-label="Enable auto-ban"
          />
        </div>

        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <label className="space-y-1">
            <span className="text-sm font-medium">Ban score</span>
            <Input
              type="number"
              value={current.agentdef_autoban_score}
              onChange={(e) => update({ agentdef_autoban_score: Number(e.target.value) })}
              disabled={!current.agentdef_autoban_enabled}
            />
          </label>
          <label className="space-y-1">
            <span className="text-sm font-medium">Observe first (minutes)</span>
            <Input
              type="number"
              value={current.agentdef_autoban_after_minutes}
              onChange={(e) => update({ agentdef_autoban_after_minutes: Number(e.target.value) })}
              disabled={!current.agentdef_autoban_enabled}
            />
          </label>
          <label className="space-y-1">
            <span className="text-sm font-medium">Action</span>
            <Select
              value={current.agentdef_autoban_action}
              onValueChange={(v) => update({ agentdef_autoban_action: v as AutobanAction })}
              disabled={!current.agentdef_autoban_enabled}
            >
              <SelectTrigger className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="temp_block">Temporary block</SelectItem>
                <SelectItem value="perm_block">Permanent block</SelectItem>
                <SelectItem value="firewall_ban">Firewall ban</SelectItem>
              </SelectContent>
            </Select>
          </label>
          <label className="space-y-1">
            <span className="text-sm font-medium">Block length (minutes)</span>
            <Input
              type="number"
              value={current.agentdef_autoban_minutes}
              onChange={(e) => update({ agentdef_autoban_minutes: Number(e.target.value) })}
              disabled={!current.agentdef_autoban_enabled || current.agentdef_autoban_action !== 'temp_block'}
            />
          </label>
        </div>

        <label className="block space-y-1">
          <span className="text-sm font-medium">Never ban (allowlist)</span>
          <Textarea
            rows={3}
            placeholder={'45.79.238.217\n203.0.113.0/24'}
            value={current.agentdef_allowlist}
            onChange={(e) => update({ agentdef_allowlist: e.target.value })}
            className="font-mono text-sm"
          />
          <span className="text-xs text-muted-foreground">
            Your own test runners: IPs or CIDR ranges, one per line or comma-separated. They are still
            detected and deceived, just never banned.
          </span>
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
      <td colSpan={7} className="bg-muted/30 px-3 py-3 md:px-4">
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
                <pre className="mt-2 max-h-48 overflow-auto rounded max-md:whitespace-pre-wrap max-md:break-all bg-muted p-2 text-[11px] leading-relaxed">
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
            {/* Phones keep client, verdict and score; the rest moves into the expanded row. */}
            <th className="px-3 py-3 md:px-4">Client</th>
            <th className="px-3 py-3 md:px-4">Verdict</th>
            <th className="px-3 py-3 md:px-4">Score</th>
            <th className="hidden px-4 py-3 md:table-cell">Signals</th>
            <th className="hidden px-4 py-3 md:table-cell">Target host</th>
            <th className="hidden px-4 py-3 md:table-cell">Engaged</th>
            <th className="hidden px-4 py-3 md:table-cell">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {data.map((d) => {
            const isOpen = open === d.client_ip
            return (
              <Fragment key={d.client_ip}>
                <tr
                  className="cursor-pointer border-b border-border/60 hover:bg-muted/40"
                  onClick={() => setOpen(isOpen ? null : d.client_ip)}
                >
                  <td className="px-3 py-3 md:px-4">
                    <div className="flex items-center gap-2">
                      <ChevronRight className={`h-4 w-4 shrink-0 transition-transform ${isOpen ? 'rotate-90' : ''}`} />
                      <IpAddress
                        ip={d.client_ip}
                        countryCode={d.country_code}
                        countryName={d.country_name}
                        className={ipWrap(d.client_ip)}
                      />
                    </div>
                  </td>
                  <td className="px-3 py-3 md:px-4">
                    <div className="flex flex-wrap items-center gap-1">
                      <VerdictBadge verdict={d.verdict} />
                      {d.banned_at && (
                        <span
                          className="rounded bg-red-500/15 px-1.5 py-0.5 text-xs text-red-600 dark:text-red-400"
                          title={`Auto-banned ${new Date(d.banned_at).toLocaleString()}`}
                        >
                          auto-banned
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-3 font-mono md:px-4">{d.score}</td>
                  <td className="hidden px-4 py-3 md:table-cell">
                    <SignalChips reasons={d.reasons} />
                  </td>
                  <td className="hidden px-4 py-3 text-muted-foreground wrap-anywhere md:table-cell">{d.host ?? '—'}</td>
                  <td className="hidden px-4 py-3 md:table-cell">
                    <EngagedLabel applied={d.active_deception_applied} />
                  </td>
                  <td className="hidden px-4 py-3 text-muted-foreground md:table-cell">
                    {new Date(d.last_seen).toLocaleString()}
                  </td>
                </tr>
                {isOpen && (
                  // The columns hidden on phones, shown at the top of the expanded row instead.
                  <tr className="md:hidden">
                    <td colSpan={7} className="space-y-2 bg-muted/30 px-3 pt-3 text-xs">
                      <SignalChips reasons={d.reasons} />
                      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
                        <dt className="text-muted-foreground">Target host</dt>
                        <dd className="break-all">{d.host ?? '—'}</dd>
                        <dt className="text-muted-foreground">Engaged</dt>
                        <dd>
                          <EngagedLabel applied={d.active_deception_applied} />
                        </dd>
                        <dt className="text-muted-foreground">Last seen</dt>
                        <dd>{new Date(d.last_seen).toLocaleString()}</dd>
                      </dl>
                    </td>
                  </tr>
                )}
                {isOpen && <CaptureRows ip={d.client_ip} />}
              </Fragment>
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
            <th className="px-3 py-3 md:px-4">Token</th>
            <th className="hidden px-4 py-3 md:table-cell">Kind</th>
            <th className="px-3 py-3 md:px-4">Served to</th>
            <th className="px-3 py-3 md:px-4">Replayed</th>
          </tr>
        </thead>
        <tbody>
          {data.map((t) => (
            <tr key={t.id} className="border-b border-border/60">
              <td className="px-3 py-3 md:px-4">
                <span className="font-mono text-xs">{t.token.slice(0, 10)}…{t.token.slice(-4)}</span>
                {/* The Kind column is hidden on phones; show it under the token instead. */}
                <div className="text-xs text-muted-foreground md:hidden">{t.kind ?? '—'}</div>
              </td>
              <td className="hidden px-4 py-3 md:table-cell">{t.kind ?? '—'}</td>
              <td className="px-3 py-3 md:px-4">
                {t.served_to_ip ? <IpAddress ip={t.served_to_ip} className={ipWrap(t.served_to_ip)} /> : '—'}
              </td>
              <td className="px-3 py-3 md:px-4">
                {t.used ? (
                  <span className="inline-flex flex-wrap items-center gap-1 text-xs text-red-600 dark:text-red-400">
                    yes — from {t.used_from_ip ? <IpAddress ip={t.used_from_ip} className={ipWrap(t.used_from_ip)} /> : 'unknown'}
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

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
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
