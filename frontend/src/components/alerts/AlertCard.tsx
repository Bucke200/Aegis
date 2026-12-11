import { Link } from 'react-router-dom'

import type { Alert } from '../../api/types'
import { formatDateTime } from '../../lib/format'
import { Chip, SeverityBadge } from '../Badges'

interface AlertCardProps {
  alert: Alert
  vipName?: string | null
  canAcknowledge: boolean
  acknowledgeOutOfScope?: boolean
  onAcknowledge: (alertId: string) => void
  acknowledging?: boolean
}

export function AlertCard({
  alert,
  vipName,
  canAcknowledge,
  acknowledgeOutOfScope = false,
  onAcknowledge,
  acknowledging = false,
}: AlertCardProps) {
  const acknowledged = Boolean(alert.acknowledged_at)
  const firstIncidentId = alert.incident_ids[0]
  const vipLabel = alert.vip_id ? (vipName ?? alert.vip_id.slice(0, 8)) : '—'

  return (
    <article data-testid="alert-card" className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        {alert.severity ? (
          <SeverityBadge severity={alert.severity} />
        ) : (
          <span className="text-xs text-slate-500">severity —</span>
        )}
        {alert.kind ? <Chip>{alert.kind}</Chip> : null}
        <span className="text-xs text-slate-500" title={alert.created_at ? new Date(alert.created_at).toLocaleString() : undefined}>
          {formatDateTime(alert.created_at)}
        </span>
        <span className="ml-auto text-xs text-slate-500">
          {acknowledged ? `Acknowledged ${formatDateTime(alert.acknowledged_at)}` : 'Unacknowledged'}
        </span>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-1.5 text-sm text-slate-700">
        <span>VIP: {vipLabel}</span>
        {alert.threat_type ? <Chip>{alert.threat_type.replace(/_/g, ' ')}</Chip> : null}
        {alert.threat_type ? null : <span className="text-xs text-slate-500">threat —</span>}
      </div>

      {alert.deliveries.length > 0 ? (
        <div className="mt-3 flex flex-wrap items-center gap-1.5">
          {alert.deliveries.map((delivery) => (
            <Chip key={delivery.id}>
              {delivery.channel}: {delivery.status}
            </Chip>
          ))}
        </div>
      ) : null}

      {(alert.escalated_at || alert.digest_sent_at) && (
        <p className="mt-2 text-xs text-slate-500">
          {alert.escalated_at ? `Escalated ${formatDateTime(alert.escalated_at)}` : null}
          {alert.escalated_at && alert.digest_sent_at ? ' · ' : null}
          {alert.digest_sent_at ? `Digest sent ${formatDateTime(alert.digest_sent_at)}` : null}
        </p>
      )}

      <div className="mt-3 flex flex-wrap items-center gap-3">
        {firstIncidentId ? (
          <Link to={`/incidents/${firstIncidentId}`} className="text-sm text-blue-700 hover:underline">
            Open incident
          </Link>
        ) : null}
        {!acknowledged ? (
          <button
            type="button"
            disabled={!canAcknowledge || acknowledging || acknowledgeOutOfScope}
            title={
              !canAcknowledge
                ? 'Viewers cannot acknowledge alerts'
                : acknowledgeOutOfScope
                  ? 'This alert is outside your VIP scope'
                  : undefined
            }
            onClick={() => onAcknowledge(alert.id)}
            className="ml-auto rounded bg-slate-900 px-3 py-1.5 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50"
          >
            {acknowledging ? 'Acknowledging…' : 'Acknowledge'}
          </button>
        ) : null}
      </div>
    </article>
  )
}
