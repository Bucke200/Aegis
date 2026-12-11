import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'

import { acknowledgeAlert, fetchAlerts, type AlertFilters } from '../api/alerts'
import { ApiError } from '../api/client'
import { SEVERITIES, type Severity } from '../api/types'
import { fetchVips } from '../api/vips'
import { AlertCard } from '../components/alerts/AlertCard'
import { useAuth } from '../auth/AuthContext'
import { canEditIncidents } from '../lib/format'

export function AlertsPage() {
  const { role } = useAuth()
  const queryClient = useQueryClient()
  const canAcknowledge = canEditIncidents(role)
  const [error, setError] = useState<string | null>(null)
  const [filters, setFilters] = useState<AlertFilters>({
    status: null,
    severity: [],
    vipId: [],
    kind: [],
    limit: 50,
  })

  const vipsQuery = useQuery({ queryKey: ['vips'], queryFn: fetchVips })
  const alertsQuery = useQuery({
    queryKey: ['alerts', filters],
    queryFn: () => fetchAlerts(filters),
    refetchInterval: 30_000,
  })

  const vipNames = useMemo(
    () => new Map((vipsQuery.data ?? []).map((vip) => [vip.id, vip.name])),
    [vipsQuery.data],
  )
  const scopedVipIds = useMemo(
    () => new Set((vipsQuery.data ?? []).map((vip) => vip.id)),
    [vipsQuery.data],
  )

  const acknowledgeMutation = useMutation({
    mutationFn: acknowledgeAlert,
    onSuccess: async () => {
      setError(null)
      await queryClient.invalidateQueries({ queryKey: ['alerts', filters] })
      await queryClient.invalidateQueries({ queryKey: ['alerts'] })
    },
    onError: (caught) => setError(caught instanceof ApiError ? caught.detail : 'Could not acknowledge the alert'),
  })

  const toggleSeverity = (severity: Severity) => {
    setError(null)
    setFilters((current) => ({
      ...current,
      severity: current.severity.includes(severity)
        ? current.severity.filter((value) => value !== severity)
        : [...current.severity, severity],
    }))
  }

  const alerts = alertsQuery.data ?? []

  return (
    <div className="grid gap-6 lg:grid-cols-[280px_minmax(0,1fr)]">
      <aside className="h-fit rounded-lg bg-white p-4 shadow-sm">
        <h2 className="mb-4 text-sm font-semibold">Filters</h2>
        <fieldset>
          <legend className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Severity</legend>
          <div className="space-y-1">
            {SEVERITIES.map((severity) => (
              <label key={severity} className="flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  checked={filters.severity.includes(severity)}
                  onChange={() => toggleSeverity(severity)}
                  className="h-4 w-4 rounded border-slate-300"
                />
                {severity}
              </label>
            ))}
          </div>
        </fieldset>

        <label className="mt-4 flex items-center gap-2 text-sm text-slate-700">
          <input
            type="checkbox"
            checked={filters.status === 'unacknowledged'}
            onChange={(event) => {
              setError(null)
              setFilters((current) => ({ ...current, status: event.target.checked ? 'unacknowledged' : null }))
            }}
            className="h-4 w-4 rounded border-slate-300"
          />
          Unacknowledged only
        </label>

        <div className="mt-4 border-t border-slate-200 pt-4">
          <label className="block text-xs font-semibold uppercase tracking-wide text-slate-500" htmlFor="alert-vip-filter">
            VIP
          </label>
          <select
            id="alert-vip-filter"
            value={filters.vipId[0] ?? ''}
            onChange={(event) => {
              setError(null)
              setFilters((current) => ({ ...current, vipId: event.target.value ? [event.target.value] : [] }))
            }}
            className="mt-2 w-full rounded border border-slate-300 bg-white px-2 py-1.5 text-sm"
          >
            <option value="">All VIPs</option>
            {(vipsQuery.data ?? []).map((vip) => (
              <option key={vip.id} value={vip.id}>
                {vip.name}
              </option>
            ))}
          </select>
        </div>
      </aside>

      <section>
        <div className="flex flex-wrap items-center gap-3">
          <h1 className="text-xl font-semibold">Alerts</h1>
          <span className="text-sm text-slate-500">{alerts.length} loaded</span>
        </div>

        {alertsQuery.isError ? (
          <p role="alert" className="mt-4 rounded bg-red-50 p-3 text-sm text-red-700">
            Could not load alerts. The list refreshes automatically when the connection recovers.
          </p>
        ) : null}
        {error ? (
          <p role="alert" className="mt-4 rounded bg-red-50 p-3 text-sm text-red-700">
            {error}
          </p>
        ) : null}

        <div className="mt-4 space-y-3">
          {alertsQuery.isLoading ? <p className="text-sm text-slate-500">Loading alerts…</p> : null}
          {!alertsQuery.isLoading && !alertsQuery.isError && alerts.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500">
              No alerts match these filters.
            </div>
          ) : null}
          {alerts.map((alert) => (
            <AlertCard
              key={alert.id}
              alert={alert}
              vipName={alert.vip_id ? (vipNames.get(alert.vip_id) ?? null) : null}
              canAcknowledge={canAcknowledge}
              acknowledgeOutOfScope={Boolean(
                role !== 'admin' && vipsQuery.data !== undefined && alert.vip_id && !scopedVipIds.has(alert.vip_id),
              )}
              onAcknowledge={(alertId) => acknowledgeMutation.mutate(alertId)}
              acknowledging={acknowledgeMutation.isPending && acknowledgeMutation.variables === alert.id}
            />
          ))}
        </div>
      </section>
    </div>
  )
}
