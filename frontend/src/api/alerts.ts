import { apiFetch } from './client'
import type { Alert, AlertKind, AlertRule, AlertRuleCreate, AlertRuleUpdate, Severity } from './types'

export interface AlertFilters {
  status: 'acknowledged' | 'unacknowledged' | null
  severity: Severity[] | string[]
  vipId: string[]
  kind: AlertKind[] | string[]
  limit?: number
}

export const EMPTY_ALERT_FILTERS: AlertFilters = {
  status: null,
  severity: [],
  vipId: [],
  kind: [],
  limit: 50,
}

export function buildAlertQuery(filters: AlertFilters): string {
  const params = new URLSearchParams()
  if (filters.status) {
    params.set('status', filters.status)
  }
  for (const value of filters.severity) {
    params.append('severity', value)
  }
  for (const value of filters.vipId) {
    params.append('vip_id', value)
  }
  for (const value of filters.kind) {
    params.append('kind', value)
  }
  const limit = Math.min(200, Math.max(50, filters.limit ?? 50))
  params.set('limit', String(limit))
  return params.toString()
}

export async function fetchAlerts(filters: AlertFilters): Promise<Alert[]> {
  return apiFetch<Alert[]>(`/alerts?${buildAlertQuery(filters)}`)
}

export async function acknowledgeAlert(alertId: string): Promise<Alert> {
  return apiFetch<Alert>(`/alerts/${alertId}/acknowledge`, { method: 'POST' })
}

export async function fetchRules(): Promise<AlertRule[]> {
  return apiFetch<AlertRule[]>('/alerts/rules')
}

export async function createRule(input: AlertRuleCreate): Promise<AlertRule> {
  return apiFetch<AlertRule>('/alerts/rules', { method: 'POST', body: input })
}

export async function updateRule(ruleId: string, input: AlertRuleUpdate): Promise<AlertRule> {
  return apiFetch<AlertRule>(`/alerts/rules/${ruleId}`, { method: 'PATCH', body: input })
}

export async function deleteRule(ruleId: string): Promise<void> {
  return apiFetch(`/alerts/rules/${ruleId}`, { method: 'DELETE' })
}
