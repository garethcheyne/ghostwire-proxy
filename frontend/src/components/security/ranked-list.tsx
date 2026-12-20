/** A titled list of labels with a count and a bar scaled to the largest count. */
export function RankedList({ title, rows }: { title: string; rows: { key: string; label: string; value: number; note?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <section className="rounded-xl border bg-card p-4 sm:p-6">
      <h2 className="mb-4 font-semibold">{title}</h2>
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nothing in this period.</p>
      ) : (
        <ul className="space-y-2.5">
          {rows.map((r) => (
            <li key={r.key} className="space-y-1 text-sm">
              <div className="flex justify-between gap-3">
                <span className="truncate" title={r.label}>{r.label}</span>
                <span className="shrink-0 text-muted-foreground">
                  {r.value.toLocaleString()}
                  {r.note && <span className="hidden sm:inline"> · {r.note}</span>}
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-muted">
                <div className="h-1.5 rounded-full bg-primary/60" style={{ width: `${(r.value / max) * 100}%` }} />
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
