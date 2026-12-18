import * as React from "react"

// A primary pointer that can hover (a mouse or trackpad). Phones and tablets can't, so a hover
// card never opens there: they get something that opens on tap instead.
const QUERY = "(hover: hover) and (pointer: fine)"

function subscribe(onChange: () => void) {
  const mql = window.matchMedia(QUERY)
  mql.addEventListener("change", onChange)
  return () => mql.removeEventListener("change", onChange)
}

export function useCanHover() {
  return React.useSyncExternalStore(
    subscribe,
    () => window.matchMedia(QUERY).matches,
    () => true
  )
}
