'use client'

import { useEffect, useState } from 'react'
import Link from 'next/link'
import { BellRing, Loader2, Share, X } from 'lucide-react'

import api from '@/lib/api'
import { Button } from '@/components/ui/button'
import { toastError, toastSuccess } from '@/lib/toast'
import {
  isPushSupported,
  registerServiceWorker,
  subscribeToPush,
  subscriptionToJson,
} from '@/lib/push-notifications'

const SNOOZE_KEY = 'gwp-push-prompt-snoozed-until'
const SNOOZE_DAYS = 14
const RESYNCED_KEY = 'gwp-push-resynced'

type Shown = 'enable' | 'install' | null

function snoozed(): boolean {
  try {
    return Number(localStorage.getItem(SNOOZE_KEY) || 0) > Date.now()
  } catch {
    return false
  }
}

/** An iPhone or iPad in Safari, not the installed app: web push only works once installed. */
function iosNotInstalled(): boolean {
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
  const standalone =
    window.matchMedia('(display-mode: standalone)').matches ||
    (navigator as Navigator & { standalone?: boolean }).standalone === true
  return ios && !standalone
}

function keysMatch(sub: PushSubscription, vapidKey: string): boolean {
  const current = sub.options?.applicationServerKey
  if (!current) return true
  const bytes = new Uint8Array(current)
  const b64 = btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  return b64 === vapidKey.replace(/=+$/, '')
}

async function sendToServer(sub: PushSubscription) {
  const json = subscriptionToJson(sub)
  await api.post('/api/alerts/push/subscribe', {
    endpoint: json.endpoint,
    p256dh_key: json.keys.p256dh,
    auth_key: json.keys.auth,
    user_agent: navigator.userAgent,
  })
}

/**
 * Subscribe this device. The permission request comes first, while still inside the tap: Safari
 * only shows its prompt as the direct result of one.
 */
async function enableOnThisDevice(): Promise<'enabled' | 'denied' | 'failed'> {
  const permission = await Notification.requestPermission()
  if (permission !== 'granted') return 'denied'
  const { data } = await api.get<{ public_key: string }>('/api/alerts/push/vapid-key')
  const reg = await registerServiceWorker()
  if (!reg) return 'failed'
  const sub = await subscribeToPush(reg, data.public_key)
  if (!sub) return 'failed'
  await sendToServer(sub)
  return 'enabled'
}

/**
 * Once per session, make sure the server still has this device's subscription, under the
 * server's current key: a restored or moved server can have lost it, which leaves the phone
 * thinking it gets alerts while nothing is sent to it.
 */
async function resync(): Promise<boolean> {
  const reg = await navigator.serviceWorker.getRegistration('/')
  const sub = await reg?.pushManager.getSubscription()
  if (!reg || !sub) return false
  try {
    if (sessionStorage.getItem(RESYNCED_KEY)) return true
  } catch {
    // no session storage: resync every load, it is one small request
  }
  const { data } = await api.get<{ public_key: string }>('/api/alerts/push/vapid-key')
  let current = sub
  if (!keysMatch(sub, data.public_key)) {
    await sub.unsubscribe()
    const fresh = await subscribeToPush(reg, data.public_key)
    if (!fresh) return false
    current = fresh
  }
  await sendToServer(current)
  try {
    sessionStorage.setItem(RESYNCED_KEY, '1')
  } catch {
    // ignore
  }
  return true
}

/**
 * Under the header: asks to turn on attack alerts on this device, until it is on or the user says
 * "Not now" (asked again in 14 days). On an iPhone in Safari it explains that alerts need the app
 * installed first. Where alerts are already on, it quietly re-registers the device once a session.
 */
export function PushPrompt() {
  const [shown, setShown] = useState<Shown>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let cancelled = false
    const decide = async () => {
      if (typeof window === 'undefined') return
      if (!isPushSupported()) {
        if (iosNotInstalled() && !snoozed()) setShown('install')
        return
      }
      if (Notification.permission === 'denied') return
      try {
        if (Notification.permission === 'granted' && (await resync())) return
        // The server must be able to send pushes at all.
        await api.get('/api/alerts/push/vapid-key')
      } catch {
        return
      }
      if (!cancelled && !snoozed()) setShown('enable')
    }
    void decide()
    return () => {
      cancelled = true
    }
  }, [])

  if (!shown) return null

  const snooze = () => {
    try {
      localStorage.setItem(SNOOZE_KEY, String(Date.now() + SNOOZE_DAYS * 86_400_000))
    } catch {
      // ignore
    }
    setShown(null)
  }

  const enable = async () => {
    setBusy(true)
    try {
      const result = await enableOnThisDevice()
      if (result === 'enabled') {
        toastSuccess('Attack alerts are on for this device')
        setShown(null)
      } else if (result === 'denied') {
        toastError('Notifications were not allowed. You can allow them in this device’s settings.')
        setShown(null)
      } else {
        toastError('Could not turn on alerts on this device')
      }
    } catch {
      toastError('Could not turn on alerts on this device')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="border-b border-brand/20 bg-brand/10 px-4 py-2 text-sm">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        {shown === 'enable' ? (
          <>
            <BellRing className="h-4 w-4 shrink-0 text-brand" />
            <span className="min-w-0 flex-1">
              Get a notification on this device when your sites are under attack or an AI agent
              is probing them.
            </span>
            {/* Its own line on a phone, beside the text on wider screens. */}
            <div className="flex w-full items-center justify-end gap-2 sm:w-auto">
              <Button size="sm" onClick={enable} disabled={busy}>
                {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                Turn on alerts
              </Button>
              <Button size="sm" variant="ghost" onClick={snooze} disabled={busy}>
                Not now
              </Button>
            </div>
          </>
        ) : (
          <>
            <Share className="h-4 w-4 shrink-0 text-brand" />
            <span className="min-w-0 flex-1">
              To get attack alerts on this iPhone, add this app to your Home Screen (Share › Add to
              Home Screen), open it from there and turn alerts on.{' '}
              <Link href="/dashboard/notifications" className="underline">
                Notifications
              </Link>
            </span>
            <Button variant="ghost" size="icon-sm" onClick={snooze} aria-label="Not now">
              <X className="h-4 w-4" />
            </Button>
          </>
        )}
      </div>
    </div>
  )
}

export default PushPrompt
