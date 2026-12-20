import type { CSSProperties } from 'react'

/** Recharts tooltips in the app's colours (its default is a white box with grey text, unreadable
 *  in the dark theme). Spread onto <Tooltip>: `<Tooltip {...chartTooltip} />`. */
export const chartTooltip: {
  contentStyle: CSSProperties
  labelStyle: CSSProperties
  cursor: { fill: string; fillOpacity: number }
} = {
  contentStyle: {
    backgroundColor: 'var(--card)',
    border: '1px solid var(--border)',
    borderRadius: '8px',
    color: 'var(--foreground)',
    fontSize: '12px',
  },
  labelStyle: { color: 'var(--muted-foreground)' },
  cursor: { fill: 'var(--muted)', fillOpacity: 0.4 },
}
