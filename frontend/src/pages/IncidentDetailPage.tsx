import { useQuery } from '@tanstack/react-query'
import { useMemo, type ReactNode } from 'react'
import { Link, useParams } from 'react-router-dom'

import { ApiError } from '../api/client'
import { fetchIncident } from '../api/incidents'
import { fetchDirectory } from '../api/users'
import type { IncidentDetail } from '../api/types'
import { useAuth } from '../auth/AuthContext'
import { SeverityBadge, StatusBadge } from '../components/Badges'
import { SuspectProfileBlock } from '../components/accounts/SuspectProfileBlock'
import { AssignControl } from '../components/incidents/AssignControl'
import { AttachedTimeline } from '../components/incidents/AttachedTimeline'
import { ComponentScores } from '../components/incidents/ComponentScores'
import { DetectionPanel } from '../components/incidents/DetectionPanel'
import { EvidencePanel } from '../components/incidents/EvidencePanel'
import { HistoryTimeline } from '../components/incidents/HistoryTimeline'
import { NotesPanel } from '../components/incidents/NotesPanel'
import { ProfilesPanel } from '../components/incidents/ProfilesPanel'
import { StatusControls } from '../components/incidents/StatusControls'
import { canEditIncidents, formatDateTime, OUTCOME_LABELS, safeExternalUrl } from '../lib/format'

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-lg bg-white p-4 shadow-sm">
      <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-slate-500">{title}</h2>
      {children}
    </section>
  )
}

export function IncidentDetailPage() {
  const { incidentId = '' } = useParams()
  const { user, role } = useAuth()

  const detailQuery = useQuery({
    queryKey: ['incident', incidentId],
    queryFn: () => fetchIncident(incidentId),
    enabled: Boolean(incidentId),
  })

  const directoryQuery = useQuery({
    queryKey: ['directory'],
    queryFn: fetchDirectory,
    enabled: canEditIncidents(role),
  })

  const userNames = useMemo(() => {
    const names = new Map<string, string>()
    if (user) {
      names.set(user.id, user.display_name ?? user.email)
    }
    for (const entry of directoryQuery.data ?? []) {
      names.set(entry.id, entry.display_name ?? entry.email)
    }
    return names
  }, [directoryQuery.data, user])

  if (detailQuery.isLoading) {
    return <p className="text-sm text-slate-500">Loading incident…</p>
  }
  if (detailQuery.isError) {
    const error = detailQuery.error
    const notFound = error instanceof ApiError && error.status === 404
    return (
      <div className="rounded-lg bg-white p-6 shadow-sm">
        <p className="text-sm text-slate-600">
          {notFound ? 'This incident does not exist or is outside your VIP scope.' : 'Could not load the incident.'}
        </p>
        <Link className="mt-3 inline-block text-sm" to="/incidents">
          Back to the feed
        </Link>
      </div>
    )
  }

  const detail = detailQuery.data as IncidentDetail
  const incident = detail.incident
  const itemText = incident.item?.text ?? null
  const itemSourceUrl = safeExternalUrl(incident.item?.url)

  return (
    <div className="space-y-6">
      <Link to="/incidents" className="text-sm">
        ← Back to the feed
      </Link>

      <header className="rounded-lg bg-white p-5 shadow-sm">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={incident.severity} />
          <StatusBadge status={incident.status} />
          <span className="text-xs text-slate-500">
            {incident.subject_type === 'account' ? 'account incident' : 'item incident'} · risk{' '}
            {incident.risk_score.toFixed(2)}
          </span>
          {incident.outcome ? (
            <span className="text-xs text-slate-500">outcome: {OUTCOME_LABELS[incident.outcome]}</span>
          ) : null}
          {incident.below_threshold ? <span className="text-xs text-amber-600">below threshold</span> : null}
          {incident.source_removed ? (
            <span
              data-testid="source-removed-badge"
              className="inline-flex items-center rounded bg-red-100 px-2 py-0.5 text-xs font-medium text-red-800"
            >
              Source removed
            </span>
          ) : null}
          {incident.subject_type === 'item' && incident.author_impersonation_pending ? (
            <span
              data-testid="impersonation-pending"
              className="inline-flex items-center rounded bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800"
            >
              Impersonation check pending
            </span>
          ) : null}
          <span className="ml-auto text-xs text-slate-500">
            detected {formatDateTime(incident.created_at)} · updated {formatDateTime(incident.updated_at)}
          </span>
        </div>

        {incident.item?.text ? (
          <p className="mt-4 whitespace-pre-wrap text-sm text-slate-800">{incident.item.text}</p>
        ) : incident.account ? (
          <p className="mt-4 text-sm text-slate-800">
            {incident.account.display_name ?? 'Unknown'} · @{incident.account.handle ?? 'unknown'} (
            {incident.account.source})
          </p>
        ) : null}

        {incident.explanation ? <p className="mt-3 text-xs text-slate-500">{incident.explanation}</p> : null}

        <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-500">
          <span>{incident.source}</span>
          {incident.language ? <span>{incident.language}</span> : null}
          {itemSourceUrl ? (
            <a href={itemSourceUrl} target="_blank" rel="noreferrer noopener">
              Open source
            </a>
          ) : null}
        </div>
      </header>

      {incident.merged_into_id ? (
        <div data-testid="merged-banner" className="rounded-lg bg-amber-50 p-4 text-sm text-amber-900 shadow-sm">
          This item incident was merged into an account incident and is read-only apart from notes.{' '}
          <Link to={`/incidents/${incident.merged_into_id}`} className="font-medium underline">
            View account incident
          </Link>
        </div>
      ) : null}
      {incident.predecessor_id ? (
        <p className="text-sm text-slate-600">
          Previous account incident:{' '}
          <Link to={`/incidents/${incident.predecessor_id}`} className="font-medium underline">
            view predecessor
          </Link>
        </p>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(280px,1fr)]">
        <div className="space-y-6">
          {incident.subject_type === 'account' ? (
            <>
              <Panel title="Profiles">
                <ProfilesPanel incident={incident} suspect={detail.account} />
              </Panel>
              <Panel title="Impersonation components">
                <ComponentScores detections={detail.detections} />
              </Panel>
              <Panel title="Attached items">
                <AttachedTimeline attached={detail.attached_items ?? incident.attached_items ?? []} />
              </Panel>
            </>
          ) : null}
          <Panel title="Detections">
            <DetectionPanel detections={detail.detections} itemText={itemText} incidentId={incident.id} />
          </Panel>
          <Panel title="Notes">
            <NotesPanel incidentId={incident.id} notes={detail.notes} userNames={userNames} />
          </Panel>
          <Panel title="History">
            <HistoryTimeline events={detail.history} userNames={userNames} />
          </Panel>
        </div>

        <div className="space-y-6">
          <Panel title="Workflow">
            <StatusControls incident={incident} />
            <div className="mt-4 border-t border-slate-200 pt-4">
              <AssignControl incident={incident} />
            </div>
          </Panel>

          <Panel title={incident.subject_type === 'account' ? 'Suspect account' : 'Account'}>
            {detail.account && incident.subject_type === 'account' ? (
              <SuspectProfileBlock profile={detail.account} />
            ) : detail.account ? (
              <dl className="space-y-1 text-sm text-slate-700">
                <div>
                  <dt className="text-xs text-slate-500">Handle</dt>
                  <dd>@{detail.account.handle ?? 'unknown'}</dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Display name</dt>
                  <dd>{detail.account.display_name ?? '—'}</dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Platform</dt>
                  <dd>
                    {detail.account.source} · {detail.account.platform_account_id}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="text-sm text-slate-500">No account data.</p>
            )}
          </Panel>

          {detail.campaign ? (
            <Panel title="Campaign">
              <dl className="space-y-1 text-sm text-slate-700">
                <div>
                  <dt className="text-xs text-slate-500">Status</dt>
                  <dd>{detail.campaign.status}</dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Coordination score</dt>
                  <dd>{detail.campaign.coordination_score?.toFixed(2) ?? '—'}</dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Accounts / items</dt>
                  <dd>
                    {detail.campaign.account_count} / {detail.campaign.item_count}
                  </dd>
                </div>
              </dl>
            </Panel>
          ) : null}

          <Panel title="Evidence">
            <EvidencePanel incidentId={incident.id} />
          </Panel>
        </div>
      </div>
    </div>
  )
}
