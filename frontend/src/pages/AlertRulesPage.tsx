import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'

import { createRule, deleteRule, fetchRules, updateRule } from '../api/alerts'
import { ApiError } from '../api/client'
import type { AlertRule } from '../api/types'
import { fetchDirectory } from '../api/users'
import { fetchVips } from '../api/vips'
import { useAuth } from '../auth/AuthContext'
import { AlertRuleForm } from '../components/alerts/AlertRuleForm'
import { canManageAlertRule, canManageVips } from '../lib/format'

export function AlertRulesPage() {
  const { user, role, scopedVipIds } = useAuth()
  const queryClient = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  const [editingRule, setEditingRule] = useState<AlertRule | null>(null)
  const [formOpen, setFormOpen] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const rulesQuery = useQuery({ queryKey: ['alert-rules'], queryFn: fetchRules })
  const vipsQuery = useQuery({ queryKey: ['vips'], queryFn: fetchVips })
  const directoryQuery = useQuery({
    queryKey: ['directory'],
    queryFn: fetchDirectory,
    enabled: role === 'admin',
  })

  const rules = rulesQuery.data ?? []
  const vipNames = useMemo(
    () => new Map((vipsQuery.data ?? []).map((vip) => [vip.id, vip.name])),
    [vipsQuery.data],
  )
  const userNames = useMemo(
    () => new Map((directoryQuery.data ?? []).map((entry) => [entry.id, entry.display_name ?? entry.email])),
    [directoryQuery.data],
  )

  const invalidate = async () => {
    await queryClient.invalidateQueries({ queryKey: ['alert-rules'] })
  }

  const createMutation = useMutation({ mutationFn: createRule, onSuccess: invalidate })
  const updateMutation = useMutation({
    mutationFn: ({ ruleId, input }: { ruleId: string; input: Parameters<typeof updateRule>[1] }) =>
      updateRule(ruleId, input),
    onSuccess: invalidate,
  })
  const deleteMutation = useMutation({
    mutationFn: (ruleId: string) => deleteRule(ruleId),
    onSuccess: invalidate,
    onError: (caught) => setError(caught instanceof ApiError ? caught.detail : 'Could not delete the alert rule'),
  })
  const toggleMutation = useMutation({
    mutationFn: ({ ruleId, enabled }: { ruleId: string; enabled: boolean }) =>
      updateRule(ruleId, { enabled }),
    onSuccess: invalidate,
    onError: (caught) => setError(caught instanceof ApiError ? caught.detail : 'Could not update the alert rule'),
  })

  const ruleIdParam = searchParams.get('rule_id')
  const vipParam = searchParams.get('vip')
  const paramRule = ruleIdParam ? rules.find((rule) => rule.id === ruleIdParam) : undefined
  const activeRule =
    editingRule ??
    (paramRule && canManageAlertRule(paramRule, role, user?.id ?? null, scopedVipIds) ? paramRule : null)
  const vipParamInScope = Boolean(vipParam && (vipsQuery.data ?? []).some((vip) => vip.id === vipParam))
  const vipParamOutOfScope = Boolean(
    vipParam && canManageVips(role) && vipsQuery.data !== undefined && !vipParamInScope,
  )
  const showForm =
    formOpen ||
    Boolean(activeRule) ||
    Boolean(vipParam && canManageVips(role) && vipsQuery.data !== undefined)

  const closeForm = () => {
    setEditingRule(null)
    setFormOpen(false)
    if (searchParams.toString()) {
      setSearchParams({}, { replace: true })
    }
  }

  const handleDelete = (rule: AlertRule) => {
    if (!window.confirm(`Delete rule "${rule.name || 'Unnamed'}"?`)) {
      return
    }
    setError(null)
    deleteMutation.mutate(rule.id, {
      onSuccess: () => {
        if (activeRule?.id === rule.id) {
          closeForm()
        }
      },
    })
  }

  const scopeLabel = (rule: AlertRule): string => {
    if (rule.scope === 'vip') {
      return rule.scope_id ? (vipNames.get(rule.scope_id) ?? rule.scope_id.slice(0, 8)) : '—'
    }
    if (!rule.scope_id) {
      return '—'
    }
    if (rule.scope_id === user?.id) {
      return 'You'
    }
    return userNames.get(rule.scope_id) ?? rule.scope_id.slice(0, 8)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold">Alert rules</h1>
        <span className="text-sm text-slate-500">{rules.length} loaded</span>
        <button
          type="button"
          onClick={() => {
            setEditingRule(null)
            setFormOpen(true)
            if (searchParams.toString()) {
              setSearchParams({}, { replace: true })
            }
          }}
          className="ml-auto rounded bg-slate-900 px-3 py-1.5 text-sm font-medium text-white"
        >
          New rule
        </button>
      </div>

      {rulesQuery.isError ? (
        <p role="alert" className="rounded bg-red-50 p-3 text-sm text-red-700">
          Could not load alert rules.
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="rounded bg-red-50 p-3 text-sm text-red-700">
          {error}
        </p>
      ) : null}
      {vipParamOutOfScope ? (
        <p role="alert" className="rounded bg-amber-50 p-3 text-sm text-amber-800">
          The VIP in this link is not in your scope or is not available. You can still create a rule by selecting a
          scope manually.
        </p>
      ) : null}

      {showForm ? (
        <AlertRuleForm
          key={activeRule?.id ?? vipParam ?? 'new'}
          initialRule={activeRule}
          presetVipId={vipParamInScope && canManageVips(role) ? vipParam : null}
          vips={vipsQuery.data ?? []}
          users={directoryQuery.data ?? []}
          currentUserId={user?.id ?? ''}
          role={role}
          onCreate={async (input) => {
            await createMutation.mutateAsync(input)
          }}
          onUpdate={async (ruleId, input) => {
            await updateMutation.mutateAsync({ ruleId, input })
          }}
          onCancel={closeForm}
          onSaved={closeForm}
        />
      ) : null}

      {rulesQuery.isLoading ? <p className="text-sm text-slate-500">Loading alert rules…</p> : null}
      {!rulesQuery.isLoading && !rulesQuery.isError && rules.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-300 p-8 text-center text-sm text-slate-500">
          No alert rules.
        </div>
      ) : null}

      <ul className="space-y-3">
        {rules.map((rule) => {
          const manageable = canManageAlertRule(rule, role, user?.id ?? null, scopedVipIds)
          return (
            <li key={rule.id} className="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{rule.name || 'Unnamed'}</span>
                <span className="rounded bg-slate-100 px-2 py-0.5 text-xs text-slate-600">
                  {rule.scope}: {scopeLabel(rule)}
                </span>
                <span className="text-xs text-slate-500">min {rule.min_severity}</span>
                <span className="text-xs text-slate-500">
                  {rule.channels.length > 0 ? rule.channels.join(', ') : 'no channels'}
                </span>
                <label className="ml-auto flex items-center gap-2 text-sm text-slate-700">
                  <input
                    type="checkbox"
                    aria-label={`Enabled for ${rule.name || 'Unnamed'}`}
                    checked={rule.enabled}
                    disabled={!manageable || toggleMutation.isPending}
                    onChange={(event) => toggleMutation.mutate({ ruleId: rule.id, enabled: event.target.checked })}
                    className="h-4 w-4 rounded border-slate-300 disabled:opacity-50"
                  />
                  Enabled
                </label>
              </div>

              {manageable ? (
                <div className="mt-3 flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setEditingRule(rule)
                      setFormOpen(true)
                    }}
                    className="rounded border border-slate-300 px-2 py-1 text-xs text-slate-700 hover:bg-slate-100"
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    disabled={deleteMutation.isPending}
                    onClick={() => handleDelete(rule)}
                    className="rounded border border-red-200 px-2 py-1 text-xs text-red-600 hover:bg-red-50 disabled:opacity-50"
                  >
                    Delete
                  </button>
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>
    </div>
  )
}
