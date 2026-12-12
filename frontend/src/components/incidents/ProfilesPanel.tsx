import { useQuery } from '@tanstack/react-query'

import { fetchOfficialAccounts } from '../../api/vips'
import type { AccountSummary, Incident } from '../../api/types'
import { SuspectProfileBlock } from '../accounts/SuspectProfileBlock'

interface ProfilesPanelProps {
  incident: Incident
  suspect: AccountSummary | null
}

export function ProfilesPanel({ incident, suspect }: ProfilesPanelProps) {
  const vipId = incident.vip_ids[0]
  const officialsQuery = useQuery({
    queryKey: ['official-accounts', vipId],
    queryFn: () => fetchOfficialAccounts(vipId as string),
    enabled: Boolean(vipId),
  })
  const officials = officialsQuery.data ?? []

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="rounded border border-slate-200 p-3">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Suspect profile</h3>
        {suspect ? (
          <SuspectProfileBlock profile={suspect} />
        ) : (
          <p className="text-sm text-slate-500">No suspect account data.</p>
        )}
      </div>
      <div className="rounded border border-slate-200 p-3">
        <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Official profiles</h3>
        {!vipId || officialsQuery.isLoading ? (
          <p className="text-sm text-slate-500">Loading official profiles…</p>
        ) : officialsQuery.isError ? (
          <p role="alert" className="text-sm text-red-600">
            Official accounts unavailable.
          </p>
        ) : officials.length === 0 ? (
          <p className="text-sm text-slate-500">No official accounts recorded for this VIP.</p>
        ) : (
          <ul className="space-y-3">
            {officials.map((official) => (
              <li key={official.id}>
                <SuspectProfileBlock profile={official} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
