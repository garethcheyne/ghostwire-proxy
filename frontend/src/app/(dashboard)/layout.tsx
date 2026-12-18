'use client'

import { Suspense, useState, useEffect } from 'react'
import { useRouter } from 'next/navigation'
import { AppShell } from '@/components/app-shell'
import { HeaderSearch } from '@/components/layout/header-search'
import { HeaderActions } from '@/components/layout/header-actions'
import { UserMenu } from '@/components/layout/user-menu'
import { UpdateBanner } from '@/components/layout/update-banner'
import { AttackBanner } from '@/components/attack-banner'
import { PushPrompt } from '@/components/notifications/push-prompt'
import { navigation, mobileTabs } from '@/components/layout/nav-config'
import { ConfirmDialogProvider } from '@/components/confirm-dialog'
import { IpActionsProvider } from '@/components/ip-actions-provider'
import { ContentSkeleton } from '@/components/load-state'
import api from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { clearLegacySession } from '@/lib/session'

export default function DashboardLayout({
  children,
}: {
  children: React.ReactNode
}) {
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
          mobileTabs={mobileTabs}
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
