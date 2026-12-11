import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { createRule, deleteRule, fetchRules } from '../api/alerts'
import { fetchMe } from '../api/auth'
import { ApiError } from '../api/client'
import type { AlertRule, MeResponse } from '../api/types'
import { fetchDirectory } from '../api/users'
import { fetchVips } from '../api/vips'
import { AuthProvider } from '../auth/AuthContext'
import { AlertRulesPage } from './AlertRulesPage'

vi.mock('../api/alerts', () => ({
  fetchAlerts: vi.fn(),
  acknowledgeAlert: vi.fn(),
  fetchRules: vi.fn(),
  createRule: vi.fn(),
  updateRule: vi.fn(),
  deleteRule: vi.fn(),
}))

vi.mock('../api/vips', () => ({
  fetchVips: vi.fn(),
}))

vi.mock('../api/users', () => ({
  fetchDirectory: vi.fn(),
}))

vi.mock('../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

const vipRule: AlertRule = {
  id: 'rule-vip-1',
  scope: 'vip',
  scope_id: 'vip-1',
  min_severity: 'high',
  channels: ['email'],
  quiet_hours: null,
  escalation_after: null,
  secondary_recipient: null,
  name: 'VIP critical',
  enabled: true,
  recipients: [{ channel: 'email', address: 'team@example.test' }],
  digest_severities: [],
  digest_interval: null,
  timezone: 'Asia/Kolkata',
  created_by: 'lead-1',
  created_at: '2026-10-05T12:00:00Z',
}

const userRule: AlertRule = {
  ...vipRule,
  id: 'rule-user-1',
  scope: 'user',
  scope_id: 'user-1',
  name: 'My rule',
  recipients: [],
  created_by: 'user-1',
}

function meFor(role: MeResponse['user']['role']): MeResponse {
  return {
    user: {
      id: 'user-1',
      email: 'user@example.test',
      display_name: 'User',
      role,
      mfa_enabled: false,
      slack_user_id: null,
      is_active: true,
      created_at: '2026-10-05T12:00:00Z',
    },
    scopes: [],
  }
}

function renderRules(initialEntry = '/alerts/rules', role: MeResponse['user']['role'] = 'analyst') {
  vi.mocked(fetchMe).mockResolvedValue(meFor(role))
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <AuthProvider>
          <AlertRulesPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('AlertRulesPage', () => {
  beforeEach(() => {
    vi.mocked(fetchRules).mockResolvedValue([vipRule, userRule])
    vi.mocked(fetchVips).mockResolvedValue([
      {
        id: 'vip-1',
        name: 'Asha Verma',
        sensitivity: 'high',
        monitoring_active: true,
        config_version: 1,
        created_at: '2026-10-05T12:00:00Z',
      },
    ])
    vi.mocked(fetchDirectory).mockResolvedValue([])
  })

  it('hides edit and delete for VIP rules an analyst cannot manage but shows them for their own rule', async () => {
    renderRules()

    expect(await screen.findByText('VIP critical')).toBeInTheDocument()
    expect(screen.getByText('My rule')).toBeInTheDocument()
    const editButtons = screen.getAllByRole('button', { name: 'Edit' })
    expect(editButtons).toHaveLength(1)
    expect(screen.getAllByRole('button', { name: 'Delete' })).toHaveLength(1)
    expect(screen.getByLabelText('Enabled for VIP critical')).toBeDisabled()
    expect(screen.getByLabelText('Enabled for My rule')).toBeEnabled()
  })

  it('prefills the VIP from an in-scope vip query param', async () => {
    renderRules('/alerts/rules?vip=vip-1', 'lead')

    expect(await screen.findByLabelText('VIP')).toHaveValue('vip-1')
    expect(screen.getByLabelText('Scope')).toHaveValue('vip')
  })

  it('shows a notice and does not prefill an out-of-scope vip query param', async () => {
    const user = userEvent.setup()
    renderRules('/alerts/rules?vip=vip-out-of-scope', 'lead')

    expect(await screen.findByRole('alert')).toHaveTextContent(/not in your scope/)
    expect(screen.getByLabelText('Scope')).toHaveValue('user')

    await user.selectOptions(screen.getByLabelText('Scope'), 'vip')
    expect(screen.getByLabelText('VIP')).toHaveValue('')
  })

  it('opens the edit form prefilled from the rule_id query param', async () => {
    renderRules(`/alerts/rules?rule_id=${userRule.id}`)

    expect(await screen.findByLabelText('Name')).toHaveValue('My rule')
  })

  it('only deletes after confirmation', async () => {
    const user = userEvent.setup()
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    vi.mocked(deleteRule).mockResolvedValue(undefined)
    renderRules()

    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(confirm).toHaveBeenCalled()
    expect(deleteRule).not.toHaveBeenCalled()

    confirm.mockReturnValue(true)
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(deleteRule).toHaveBeenCalledWith(userRule.id))
  })

  it('surfaces a generic 422 detail from create verbatim', async () => {
    const user = userEvent.setup()
    vi.mocked(createRule).mockRejectedValue(new ApiError(422, "unknown timezone 'Nowhere/Special'"))
    renderRules()

    await user.click(await screen.findByRole('button', { name: 'New rule' }))
    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    expect(await screen.findByRole('alert')).toHaveTextContent("unknown timezone 'Nowhere/Special'")
  })
})
