"use client"

import * as React from "react"
import Link from "next/link"
import { usePathname } from "next/navigation"
import { Menu } from "lucide-react"

import { cn } from "@/lib/utils"
import { useSidebar } from "@/components/ui/sidebar"
import { isNavItemActive, type NavItem } from "./types"

/** How far the page must scroll in one direction before the bar folds or unfolds. */
const FOLD_THRESHOLD = 12

/**
 * Folds the bar to icons while the page scrolls down and unfolds it on the way back up (or at the
 * top), so it covers less of what you are reading. Watches the shell's scrolling page area.
 */
function useFolded(pathname: string) {
  const [folded, setFolded] = React.useState(false)
  // A new page starts unfolded (adjusted while rendering, not in an effect).
  const [shownFor, setShownFor] = React.useState(pathname)
  if (shownFor !== pathname) {
    setShownFor(pathname)
    setFolded(false)
  }

  React.useEffect(() => {
    const main = document.querySelector<HTMLElement>('[data-slot="app-main"]')
    if (!main) return
    let last = main.scrollTop
    const onScroll = () => {
      const top = main.scrollTop
      if (top <= 0) {
        setFolded(false)
      } else if (top - last > FOLD_THRESHOLD) {
        setFolded(true)
      } else if (last - top > FOLD_THRESHOLD) {
        setFolded(false)
      } else {
        return
      }
      last = top
    }
    main.addEventListener("scroll", onScroll, { passive: true })
    return () => main.removeEventListener("scroll", onScroll)
  }, [pathname])

  return folded
}

/**
 * Native-style bottom tab bar for phones: a floating glass bar with the destinations worth one
 * thumb tap, then "More", which opens the same sheet as the header's menu button. Hidden from md
 * upwards, where the sidebar does this job.
 *
 * Sizing: a 64px bar (52px folded) floating max(12px, safe-area inset) above the bottom edge. The
 * shell's spacer under the page and the app's toast offset assume 64px + that gap + 12px; change
 * one and change them all.
 */
export function MobileTabBar({ tabs }: { tabs: NavItem[] }) {
  const pathname = usePathname()
  const { setOpenMobile } = useSidebar()
  const folded = useFolded(pathname)

  // "More" lights up whenever you're somewhere that isn't one of the tabs, so the bar always
  // shows where you are.
  const onNamedTab = tabs.some((tab) => isNavItemActive(tab, pathname))
  const tabClass = (active: boolean) =>
    cn(
      "relative flex min-w-0 flex-1 flex-col items-center justify-center rounded-full px-1",
      "text-[11px] font-semibold transition-all duration-200 motion-reduce:transition-none",
      // 56px tall (44px folded): a comfortable tap target either way.
      folded ? "min-h-11 gap-0" : "min-h-14 gap-1",
      active
        ? "bg-foreground/10 text-foreground dark:bg-black/45"
        : "text-muted-foreground hover:text-foreground active:text-foreground"
    )
  const labelClass = cn(
    "max-w-full truncate leading-none transition-all duration-200 motion-reduce:transition-none",
    folded ? "max-h-0 opacity-0" : "max-h-4 opacity-100"
  )

  return (
    <nav
      aria-label="Primary"
      data-folded={folded ? "" : undefined}
      className={cn(
        "fixed inset-x-3 z-40 md:hidden",
        // Floats above the iPhone home indicator (or 12px above the edge without one).
        "bottom-[max(0.75rem,env(safe-area-inset-bottom))]",
        // Glass: the page shows through, blurred. The one blurred surface the design allows.
        "rounded-full border border-border/60 bg-background/70 p-1 shadow-lg shadow-black/20",
        "backdrop-blur-xl backdrop-saturate-150 supports-backdrop-filter:bg-background/55",
        "dark:border-white/10"
      )}
    >
      <div className="flex items-stretch gap-1">
        {tabs.map((tab) => {
          const active = isNavItemActive(tab, pathname)
          const Icon = tab.icon
          return (
            <Link key={tab.href} href={tab.href} aria-current={active ? "page" : undefined} className={tabClass(active)}>
              <span className="relative">
                <Icon className={cn("h-6 w-6 shrink-0", active && "stroke-[2.5]")} />
                {tab.badge ? (
                  <span
                    className="absolute -right-3 -top-2 min-w-5 rounded-full bg-destructive px-1.5 py-0.5 text-center text-[10px] font-bold leading-none text-white"
                    aria-label={`${tab.badge} new`}
                  >
                    {tab.badge > 99 ? "99+" : tab.badge}
                  </span>
                ) : null}
              </span>
              <span className={labelClass}>{tab.title}</span>
            </Link>
          )
        })}

        <button
          type="button"
          onClick={() => setOpenMobile(true)}
          aria-label="Open navigation menu"
          className={tabClass(!onNamedTab)}
        >
          <Menu className={cn("h-6 w-6 shrink-0", !onNamedTab && "stroke-[2.5]")} />
          <span className={labelClass}>More</span>
        </button>
      </div>
    </nav>
  )
}
