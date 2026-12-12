import { Link } from 'react-router-dom'

import type { AttachedItem } from '../../api/types'
import { formatDateTime, safeExternalUrl } from '../../lib/format'
import { Chip } from '../Badges'

function byAttachedAt(left: AttachedItem, right: AttachedItem): number {
  const leftTime = left.attached_at ? new Date(left.attached_at).getTime() : Number.POSITIVE_INFINITY
  const rightTime = right.attached_at ? new Date(right.attached_at).getTime() : Number.POSITIVE_INFINITY
  if (leftTime !== rightTime) {
    return leftTime - rightTime
  }
  return (left.item?.id ?? '').localeCompare(right.item?.id ?? '')
}

export function AttachedTimeline({ attached }: { attached: AttachedItem[] }) {
  if (attached.length === 0) {
    return <p className="text-sm text-slate-500">No items attached yet.</p>
  }
  const ordered = [...attached].sort(byAttachedAt)
  return (
    <ol data-testid="attached-timeline" className="space-y-2">
      {ordered.map((entry, index) => {
        const sourceUrl = safeExternalUrl(entry.item?.url)
        return (
        <li
          key={entry.item?.id ?? `attached-${index}`}
          data-testid="attached-item"
          className="rounded border border-slate-200 p-3"
        >
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
            <span>{formatDateTime(entry.attached_at)}</span>
            {entry.item_risk != null ? <Chip>risk {entry.item_risk.toFixed(2)}</Chip> : null}
            {entry.merged_into_id ? <Chip>merged</Chip> : null}
            {sourceUrl ? (
              <a href={sourceUrl} target="_blank" rel="noreferrer noopener" className="ml-auto font-medium">
                Open source
              </a>
            ) : null}
          </div>
          <p className="mt-2 line-clamp-2 text-sm text-slate-800">{entry.item?.text ?? 'No text content'}</p>
          {entry.merged_into_id ? (
            <Link
              to={`/incidents/${entry.item_incident_id ?? entry.merged_into_id}`}
              className="mt-2 inline-block text-xs font-medium"
            >
              View merged incident
            </Link>
          ) : entry.item_incident_id ? (
            <Link to={`/incidents/${entry.item_incident_id}`} className="mt-2 inline-block text-xs font-medium">
              View item incident
            </Link>
          ) : null}
        </li>
        )
      })}
    </ol>
  )
}
