'use client'

import { useState } from 'react'
import Link from 'next/link'
import { Bot, ShieldAlert, X } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { IpAddress } from '@/components/ip-address'
import { useAttackStatus, type AttackStatus } from '@/lib/queries/waf'

const DISMISSED_KEY = 'gwp-attack-banner-dismissed'

/** What the banner is showing: dismissing it hides this, and anything new shows it again. */
function signature(status: AttackStatus): string {
  const agents = status.agents.map((a) => `${a.ip}/${a.verdict}`).join(',')
  return `${status.level}|${status.attack?.peak_at ?? ''}|${agents}`
}

function readDismissed(): string | null {
  try {
    return sessionStorage.getItem(DISMISSED_KEY)
  } catch {
    return null
  }
}

/**
 * The strip under the header on every page while the sites are under attack (red) or an attack
 * is suspected (amber: an AI agent seen in the last 30 minutes and not blocked). Every address in
 * it opens the IP card, so the attacker can be blocked from here.
 */
export function AttackBanner() {
  const { data: status } = useAttackStatus()
  const [dismissed, setDismissed] = useState<string | null>(readDismissed)

  if (!status || status.level === 'none') return null
  const sig = signature(status)
  if (dismissed === sig) return null

  const dismiss = () => {
    try {
      sessionStorage.setItem(DISMISSED_KEY, sig)
    } catch {
      // private mode: hide it for this page view only
    }
    setDismissed(sig)
  }

  const attack = status.attack
  const agents = status.agents
  const red = status.level === 'attack'

  return (
    <div
      role="alert"
      className={`border-b px-4 py-2 text-sm ${
        red
          ? 'border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-300'
          : 'border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300'
      }`}
    >
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          {attack && (
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span className="font-semibold">Under attack</span>
              <span className="text-foreground/80">
                {attack.peak_events_per_minute.toLocaleString()} threat events a minute, mostly{' '}
                {attack.category_text}.
              </span>
              {/* Phones show the top source only, to keep the strip short. */}
              {attack.source_ips.slice(0, 2).map((ip, i) => (
                <span key={ip} className={i > 0 ? 'hidden sm:inline-flex' : 'inline-flex'}>
                  <IpAddress ip={ip} />
                </span>
              ))}
              <MoreCount total={attack.source_ips.length} phone={1} desktop={2} />
              <Button asChild variant="link" size="sm" className="h-auto p-0 text-current underline">
                <Link href="/dashboard/threats">View threats</Link>
              </Button>
            </div>
          )}
          {agents.length > 0 && (
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <Bot className="h-4 w-4 shrink-0" />
              <span className="font-semibold">
                {agents.some((a) => a.verdict === 'confirmed') ? 'AI agent attack' : 'Suspected attack'}
              </span>
              <span className="text-foreground/80">
                {status.agent_count === 1
                  ? 'An AI agent is probing your sites:'
                  : `${status.agent_count} AI agents are probing your sites:`}
              </span>
              {agents.slice(0, 3).map((a, i) => (
                <span
                  key={a.ip}
                  className={`${i > 0 ? 'hidden sm:inline-flex' : 'inline-flex'} items-center gap-1`}
                >
                  <IpAddress ip={a.ip} countryCode={a.country_code} />
                  <span className="text-xs text-muted-foreground">
                    {a.verdict}, score {a.score}
                    {a.allowlisted ? ', your never-ban list' : ''}
                  </span>
                </span>
              ))}
              <MoreCount total={status.agent_count} phone={1} desktop={3} />
              <Button asChild variant="link" size="sm" className="h-auto p-0 text-current underline">
                <Link href="/dashboard/agent-detection">View agents</Link>
              </Button>
            </div>
          )}
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          className="shrink-0 text-current hover:text-current"
          onClick={dismiss}
          aria-label="Hide until something new happens"
          title="Hide until something new happens"
        >
          <X className="h-4 w-4" />
        </Button>
      </div>
    </div>
  )
}

/** "+N more" for the addresses not shown: fewer are shown on a phone. */
function MoreCount({ total, phone, desktop }: { total: number; phone: number; desktop: number }) {
  return (
    <>
      {total > phone && (
        <span className="text-xs text-muted-foreground sm:hidden">+{total - phone} more</span>
      )}
      {total > desktop && (
        <span className="hidden text-xs text-muted-foreground sm:inline">+{total - desktop} more</span>
      )}
    </>
  )
}

export default AttackBanner
