import { useEffect, useState } from 'react'

import { revealDetection } from '../../api/incidents'
import type { Detection, DetectionSpan, RevealResponse } from '../../api/types'

export type RevealFn = (incidentId: string, detectionId: string, findingIndex: number) => Promise<RevealResponse>

interface MaskedEntry {
  index: number
  masked: string
  category: string
}

function maskedEntries(detection: Detection): MaskedEntry[] {
  const source = Array.isArray(detection.details.findings)
    ? (detection.details.findings as unknown[])
    : Array.isArray(detection.details.matched)
      ? (detection.details.matched as unknown[])
      : []
  const entries: MaskedEntry[] = []
  source.forEach((entry, index) => {
    if (!entry || typeof entry !== 'object') {
      return
    }
    const record = entry as Record<string, unknown>
    if (typeof record.masked !== 'string' || !record.masked) {
      return
    }
    const category =
      typeof record.type === 'string'
        ? record.type
        : typeof record.kind === 'string'
          ? record.kind
          : (detection.label ?? detection.detector)
    entries.push({ index, masked: record.masked, category })
  })
  return entries
}

interface Interval {
  start: number
  end: number
  category?: string
}

function offsetIntervals(spans: DetectionSpan[], textLength: number): Interval[] {
  const intervals: Interval[] = []
  for (const span of spans) {
    if (typeof span.start !== 'number' || typeof span.end !== 'number') {
      continue
    }
    const start = Math.max(0, Math.min(span.start, textLength))
    const end = Math.max(start, Math.min(span.end, textLength))
    if (end > start) {
      intervals.push({ start, end, category: span.category })
    }
  }
  return intervals.sort((left, right) => left.start - right.start)
}

function mergeIntervals(intervals: Interval[]): Interval[] {
  const merged: Interval[] = []
  for (const interval of intervals) {
    const previous = merged.at(-1)
    if (previous && interval.start <= previous.end) {
      previous.end = Math.max(previous.end, interval.end)
      if (interval.category && previous.category !== interval.category) {
        previous.category = `${previous.category ?? 'span'}, ${interval.category}`
      }
    } else {
      merged.push({ ...interval })
    }
  }
  return merged
}

export function HighlightedText({ text, spans }: { text: string; spans: DetectionSpan[] }) {
  const merged = mergeIntervals(offsetIntervals(spans, text.length))
  if (merged.length === 0) {
    return <p className="whitespace-pre-wrap text-sm text-slate-800">{text}</p>
  }

  const segments: Array<{ key: string; content: string; category?: string; isMark: boolean }> = []
  let cursor = 0
  merged.forEach((interval, index) => {
    if (interval.start > cursor) {
      segments.push({ key: `plain-${index}`, content: text.slice(cursor, interval.start), isMark: false })
    }
    segments.push({
      key: `mark-${index}`,
      content: text.slice(interval.start, interval.end),
      category: interval.category,
      isMark: true,
    })
    cursor = interval.end
  })
  if (cursor < text.length) {
    segments.push({ key: 'plain-tail', content: text.slice(cursor), isMark: false })
  }

  return (
    <p className="whitespace-pre-wrap text-sm text-slate-800">
      {segments.map((segment) =>
        segment.isMark ? (
          <mark
            key={segment.key}
            title={segment.category}
            className="rounded bg-amber-200 px-0.5 text-slate-900"
            data-testid="span-highlight"
          >
            {segment.content}
          </mark>
        ) : (
          <span key={segment.key}>{segment.content}</span>
        ),
      )}
    </p>
  )
}

export function DetectionPanel({
  detections,
  itemText,
  incidentId,
  onReveal,
}: {
  detections: Detection[]
  itemText: string | null
  incidentId?: string | null
  onReveal?: RevealFn
}) {
  const [revealed, setRevealed] = useState<Record<string, RevealResponse>>({})
  const [pending, setPending] = useState<Record<string, boolean>>({})
  const [revealError, setRevealError] = useState<string | null>(null)
  const detectionsSignature = JSON.stringify(
    detections.map((detection) => ({ id: detection.id, count: maskedEntries(detection).length })),
  )

  useEffect(() => {
    setRevealed({})
  }, [incidentId, detectionsSignature])

  if (detections.length === 0) {
    return <p className="text-sm text-slate-500">No detections recorded.</p>
  }

  const reveal = async (detection: Detection, entry: MaskedEntry) => {
    if (!incidentId) {
      return
    }
    const key = `${detection.id}:${entry.index}`
    setPending((current) => ({ ...current, [key]: true }))
    setRevealError(null)
    try {
      const result = await (onReveal ?? revealDetection)(incidentId, detection.id, entry.index)
      setRevealed((current) => ({ ...current, [key]: result }))
    } catch {
      setRevealError('Reveal failed.')
    } finally {
      setPending((current) => ({ ...current, [key]: false }))
    }
  }

  const hide = (detection: Detection, entry: MaskedEntry) => {
    const key = `${detection.id}:${entry.index}`
    setRevealed((current) => {
      const next = { ...current }
      delete next[key]
      return next
    })
  }
  return (
    <ul className="space-y-3">
      {detections.map((detection) => {
        const fragments = detection.spans.filter(
          (span) => typeof span.start !== 'number' && typeof span.text === 'string' && span.text,
        )
        const rationale = typeof detection.details.rationale === 'string' ? detection.details.rationale : null
        const specificity = detection.details.specificity
        const entries = maskedEntries(detection)
        return (
          <li key={detection.id} data-testid="detection" className="rounded border border-slate-200 p-3">
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <span className="font-medium">{detection.detector}</span>
              <span className="text-slate-500">v{detection.model_version}</span>
              <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-600">
                {detection.input_variant}
              </span>
              {detection.label ? <span className="text-xs text-slate-600">label: {detection.label}</span> : null}
              <span className="ml-auto font-mono text-sm">{(detection.score * 100).toFixed(0)}%</span>
            </div>
            {detection.input_variant === 'text' && itemText && detection.spans.length > 0 ? (
              <div className="mt-2 rounded bg-slate-50 p-2">
                <HighlightedText text={itemText} spans={detection.spans} />
              </div>
            ) : null}
            {fragments.length > 0 ? (
              <div className="mt-2 flex flex-wrap gap-1">
                {fragments.map((span, index) => (
                  <span key={index} className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900">
                    {String(span.text)}
                  </span>
                ))}
              </div>
            ) : null}
            {rationale ? <p className="mt-2 text-xs text-slate-500">{rationale}</p> : null}
            {specificity && typeof specificity === 'object' ? (
              <p className="mt-1 text-xs text-slate-500">
                specificity:{' '}
                {Object.entries(specificity as Record<string, unknown>)
                  .filter(([, value]) => Boolean(value))
                  .map(([key, value]) => `${key}=${String(value)}`)
                  .join(', ') || 'none'}
              </p>
            ) : null}
            {entries.length > 0 ? (
              <div className="mt-2 space-y-1">
                {entries.map((entry) => {
                  const key = `${detection.id}:${entry.index}`
                  const shown = revealed[key]
                  return (
                    <div key={entry.index} className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="text-slate-500">{entry.category}:</span>
                      <span className="font-mono text-slate-800">{shown ? shown.value : entry.masked}</span>
                      {detection.revealable?.[entry.index] === true && incidentId ? (
                        shown ? (
                          <button
                            type="button"
                            className="text-blue-700 underline"
                            onClick={() => hide(detection, entry)}
                          >
                            Hide
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="text-blue-700 underline disabled:text-slate-400"
                            disabled={Boolean(pending[key])}
                            onClick={() => void reveal(detection, entry)}
                          >
                            Reveal
                          </button>
                        )
                      ) : null}
                    </div>
                  )
                })}
                {revealError ? <p className="text-xs text-red-600">{revealError}</p> : null}
              </div>
            ) : null}
          </li>
        )
      })}
    </ul>
  )
}
