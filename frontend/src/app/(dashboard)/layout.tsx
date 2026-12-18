'use client'

import { Suspense, useEffect, useMemo, useState } from 'react'
import { useRouter } from 'next/navigation'
import { AppShell } from '@/components/app-shell'
import { HeaderSearch } from '@/components/layout/header-search'
import { HeaderActions } from '@/components/layout/header-actions'
import { UserMenu } from '@/components/layout/user-menu'
import { UpdateBanner } from '@/components/layout/update-banner'
import { AttackBanner } from '@/components/attack-banner'
import { PushPrompt } from '@/components/notifications/push-prompt'
import { navigation, mobileTabs } from '@/components/layout/nav-config'
import { useAttackStatus } from '@/lib/queries/waf'
import { ConfirmDialogProvider } from '@/components/confirm-dialog'
import { IpActionsProvider } from '@/components/ip-actions-provider'
import { ContentSkeleton } from '@/components/load-state'
import api from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { clearLegacySession } from '@/lib/session'

/**
 * The phone tab bar, with a count on Threats while something is attacking: the IPs behind a
 * current attack plus the AI agents probing right now that aren't blocked.
 */
function useMobileTabs() {
  const { data } = useAttackStatus()
  return useMemo(() => {
    if (!data || data.level === 'none') return mobileTabs
    const ips = new Set([...(data.attack?.source_ips ?? []), ...data.agents.map((a) => a.ip)])
    const attackers = ips.size + Math.max(0, data.agent_count - data.agents.length)
    return mobileTabs.map((tab) =>
      tab.href === '/dashboard/threats' && attackers > 0 ? { ...tab, badge: attackers } : tab,
    )
  }, [data])
}

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode
}) {
  const tabs = useMobileTabs()
  const router = useRouter()
  const [version, setVersion] = useState<string | null>(null)

  // src/proxy.ts already sent anyone without a session cookie to sign-in, so the dashboard renders
  // straight away and this check runs alongside the page's own requests instead of before them.
  // It catches a cookie whose session has expired or been revoked; so does the API (every call
  // checks the session, and a 401 goes to sign-in in src/lib/api.ts), so no data is shown either way.
  useEffect(() => {
    let cancelled = false
    const toLogin = () => {
      clearLegacySession()
      const next = window.location.pathname + window.location.search
      router.replace(`/auth/login?next=${encodeURIComponent(next)}`)
    }
    authClient
      .getSession()
      .then(({ data, error }) => {
        // An error here is a network or server failure, not "signed out": leave that to the
        // API's 401 handling rather than bouncing a signed-in user to the sign-in page.
        if (!cancelled && !data && !error) toLogin()
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [router])

  // The version for the sidebar footer.
  useEffect(() => {
    api.get('/version').then(res => setVersion(res.data.version)).catch(() => {})
  }, [])

  return (
    <ConfirmDialogProvider>
      <IpActionsProvider>
        <AppShell
          product={{
            name: 'Ghostwire Proxy',
            line: 'Reverse Proxy Manager',
            logo: '/logo.png',
            logoLight: '/logo-black.png',
            href: '/dashboard',
          }}
          nav={navigation}
          mobileTabs={tabs}
          // Last line of defence on phones: whatever a page gets wrong, the page never pans sideways
          // (every page was checked to fit at 375 and 430px; this only stops a future slip wobbling).
          mainClassName="max-md:overflow-x-hidden"
          version={version}
          aboutHref="/dashboard/about"
          headerStart={<HeaderSearch />}
          headerActions={<HeaderActions />}
          userMenu={<UserMenu />}
          banner={
            <>
              <AttackBanner />
              <PushPrompt />
              <UpdateBanner />
            </>
          }
        >
          {/* Pages that read the URL (useSearchParams) render in the browser only; the rest of the
              page, and the shell, are prerendered around them. */}
          <Suspense fallback={<ContentSkeleton stats={4} rows={4} />}>{children}</Suspense>
        </AppShell>
      </IpActionsProvider>
    </ConfirmDialogProvider>
  )
}
