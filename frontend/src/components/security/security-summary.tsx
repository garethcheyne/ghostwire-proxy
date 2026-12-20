'use client'

import { useRouter } from 'next/navigation'
import { Flame, ShieldAlert, ShieldCheck, Swords } from 'lucide-react'
import { StatCard } from '@/components/stat-card'
import { useSecurityOverview } from '@/lib/queries/security'

/** The home dashboard's security strip: the last 24 hours at a glance, each tile opening Security. */
export function SecuritySummary() {
  const router = useRouter()
  const { data: o } = useSecurityOverview('24h')
  if (!o) return null
  const open = () => router.push('/dashboard/security')
  const waiting = o.firewalls.reduce((n, f) => n + (f.enabled ? f.pending : 0), 0)
  const failing = o.firewalls.reduce((n, f) => n + (f.enabled ? f.failing : 0), 0)
  return (
    <div className="grid grid-cols-2 gap-3 sm:gap-4 md:gap-6 lg:grid-cols-4">
      <StatCard
        title="Attacks today"
        value={o.incidents.toLocaleString()}
        icon={Swords}
        tone={o.incidents ? 'warning' : 'default'}
        description={`from ${o.attacking_ips} IPs`}
        onClick={open}
      />
      <StatCard
        title="Reached your apps"
        value={o.attack_requests_reached_app.toLocaleString()}
        icon={ShieldAlert}
        tone={o.attack_requests_reached_app ? 'danger' : 'success'}
        description={`of ${o.attack_requests.toLocaleString()} attack requests`}
        onClick={open}
      />
      <StatCard
        title="Refused by the proxy"
        value={o.requests_blocked.toLocaleString()}
        icon={ShieldCheck}
        tone="success"
        description={`${o.blocks_new} IPs blocked today`}
        onClick={open}
      />
      <StatCard
        title="Firewalls"
        value={o.firewalls.length === 0 ? 'None' : failing ? `${failing} failing` : waiting ? `${waiting} waiting` : 'Up to date'}
        icon={Flame}
        tone={failing ? 'danger' : waiting ? 'warning' : o.firewalls.length ? 'success' : 'default'}
        description={`${o.actors.firewall_banned.toLocaleString()} IPs banned`}
        onClick={open}
      />
    </div>
  )
}
