import { useQuery } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { useLocation } from 'react-router-dom'

import { fetchSourceHealth } from '../api/sources'
import type { SourceHealthStatus } from '../api/types'
import { formatDateTime } from '../lib/format'

const STATUS_LABELS: Record<SourceHealthStatus, string> = {
  healthy: 'Healthy',
  degraded: 'Degraded',
  auth_failed: 'Auth failed',
  stale: 'Stale',
}

const STATUS_STYLES: Record<SourceHealthStatus, string> = {
  healthy: 'bg-emerald-100 text-emerald-800',
  degraded: 'bg-amber-100 text-amber-800',
  auth_failed: 'bg-red-100 text-red-800',
  stale: 'bg-orange-100 text-orange-800',
}

const BADNESS: Record<SourceHealthStatus, number> = {
  healthy: 0,
  stale: 1,
  degraded: 2,
  auth_failed: 3,
}

export function SourceHealthIndicator() {
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement | null>(null)
  const location = useLocation()
  const query = useQuery({
    queryKey: ['source-health'],
    queryFn: fetchSourceHealth,
    refetchInterval: 60_000,
  })

  useEffect(() => {
    setOpen(false)
  }, [location.pathname])

  useEffect(() => {
    if (!open) {
      return
    }
    const handleMouseDown = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false)
      }
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', handleMouseDown)
    document.addEventListener('keydown', handleKeyDown)
    return () => {
      document.removeEventListener('mousedown', handleMouseDown)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [open])

  if (query.isError) {
    return (
      <span
        data-testid="source-health-error"
        className="flex items-center gap-1.5 text-xs text-slate-400"
        title="source status unavailable"
      >
        <span className="h-2 w-2 rounded-full bg-slate-300" />
        source status unavailable
      </span>
    )
  }

  const rows = query.data ?? []
  const worst = rows.reduce<SourceHealthStatus | null>((current, row) => {
    if (row.status === 'healthy') {
      return current
    }
    if (current === null || BADNESS[row.status] > BADNESS[current]) {
      return row.status
    }
    return current
  }, null)

  if (!worst) {
    return null
  }

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        aria-expanded={open}
        aria-label={`Source health: ${STATUS_LABELS[worst]}`}
        onClick={() => setOpen((value) => !value)}
        className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[worst]}`}
      >
        <span className="h-2 w-2 rounded-full bg-current" />
        {STATUS_LABELS[worst]}
      </button>
      {open ? (
        <div className="absolute right-0 top-full z-50 mt-2 w-80 rounded-lg border border-slate-200 bg-white p-3 shadow-lg">
          <ul className="space-y-2">
            {rows.map((row) => (
              <li key={row.source} className="rounded border border-slate-200 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-slate-700">{row.source}</span>
                  <span className={`rounded px-1.5 py-0.5 font-medium ${STATUS_STYLES[row.status]}`}>
                    {STATUS_LABELS[row.status]}
                  </span>
                </div>
                <p className="mt-1 text-slate-500">
                  last item {formatDateTime(row.last_item_at)} · checked {formatDateTime(row.checked_at)}
                </p>
                {row.last_error ? <p className="mt-1 text-red-600">{row.last_error}</p> : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  )
}
