import type { Detection } from '../../api/types'

const COMPONENTS = ['handle', 'display_name', 'metadata', 'avatar', 'bio'] as const

function numberDetail(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null
}

export function ComponentScores({ detections }: { detections: Detection[] }) {
  const detection = detections
    .filter((entry) => entry.detector === 'impersonation')
    .sort((left, right) => new Date(right.created_at).getTime() - new Date(left.created_at).getTime())[0]
  if (!detection) {
    return <p className="text-sm text-slate-500">No impersonation component scores recorded.</p>
  }

  const components =
    detection.details.components && typeof detection.details.components === 'object'
      ? (detection.details.components as Record<string, unknown>)
      : {}
  const discount = numberDetail(detection.details.discount)
  const threshold = numberDetail(detection.details.threshold)
  const prescreen = numberDetail(detection.details.prescreen_score)
  const state = typeof detection.details.state === 'string' ? detection.details.state : null

  return (
    <div className="space-y-3">
      <ul className="space-y-2">
        {COMPONENTS.map((name) => {
          const value = numberDetail(components[name]) ?? 0
          const pct = Math.round(Math.min(Math.max(value, 0), 1) * 100)
          return (
            <li key={name} data-testid="component-score" className="flex items-center gap-3 text-sm">
              <span className="w-28 shrink-0 capitalize text-slate-600">{name.replace(/_/g, ' ')}</span>
              <span className="h-2 flex-1 rounded bg-slate-200">
                <span className="block h-2 rounded bg-slate-700" style={{ width: `${pct}%` }} />
              </span>
              <span className="w-10 shrink-0 text-right font-mono text-xs text-slate-600">{value.toFixed(2)}</span>
            </li>
          )
        })}
      </ul>
      <div className="flex flex-wrap gap-3 text-xs text-slate-500">
        {prescreen != null ? <span>pre-screen {prescreen.toFixed(2)}</span> : null}
        {threshold != null ? <span>threshold {threshold.toFixed(2)}</span> : null}
        {state ? <span>state: {state.replace(/_/g, ' ')}</span> : null}
        <span>score {(detection.score * 100).toFixed(0)}%</span>
      </div>
      {discount != null && discount < 1 ? (
        <p className="text-xs text-amber-600">
          Parody/fan discount ×{discount.toFixed(2)} applied to the combined score.
        </p>
      ) : null}
    </div>
  )
}
