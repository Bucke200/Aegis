import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { acknowledgeAlert, fetchAlerts } from '../api/alerts'
import { fetchMe } from '../api/auth'
import { ApiError } from '../api/client'
import type { Alert, MeResponse, UserRole } from '../api/types'
import { fetchVips } from '../api/vips'
import { AuthProvider } from '../auth/AuthContext'
import { AlertsPage } from './AlertsPage'

vi.mock('../api/alerts', () => ({
  fetchAlerts: vi.fn(),
  acknowledgeAlert: vi.fn(),
}))

vi.mock('../api/vips', () => ({
  fetchVips: vi.fn(),
}))

vi.mock('../api/auth', () => ({
  login: vi.fn(),
  logout: vi.fn(),
  fetchMe: vi.fn(),
  updateMe: vi.fn(),
  enrollMfa: vi.fn(),
  verifyMfa: vi.fn(),
}))

const alert: Alert = {
  id: 'alert-1',
  rule_id: null,
  incident_ids: ['incident-1'],
  group_key: 'group-1',
  vip_id: 'vip-1',
  user_id: null,
  severity: 'critical',
  threat_type: 'violent_threat',
  kind: 'immediate',
  window_ends_at: null,
  created_at: '2026-10-05T12:00:00Z',
  acknowledged_at: null,
  acknowledged_by: null,
  escalated_at: null,
  digest_sent_at: null,
  deliveries: [
    { id: 'delivery-1', channel: 'email', status: 'sent', kind: 'initial', attempts: 1, sent_at: '2026-10-05T12:01:00Z' },
  ],
}

function meFor(role: UserRole): MeResponse {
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

function renderAlerts(role: UserRole) {
  vi.mocked(fetchMe).mockResolvedValue(meFor(role))
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/alerts']}>
        <AuthProvider>
          <AlertsPage />
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('AlertsPage', () => {
  beforeEach(() => {
    vi.mocked(acknowledgeAlert).mockReset()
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
  })

  it('lists mocked alerts with the resolved VIP name', async () => {
    vi.mocked(fetchAlerts).mockResolvedValue([alert])
    renderAlerts('analyst')

    expect(await screen.findByText('VIP: Asha Verma')).toBeInTheDocument()
    expect(screen.getByText('email: sent')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Acknowledge' })).toBeEnabled())
  })

  it('shows an empty state when no alerts match', async () => {
    vi.mocked(fetchAlerts).mockResolvedValue([])
    renderAlerts('analyst')

    expect(await screen.findByText('No alerts match these filters.')).toBeInTheDocument()
  })

  it('shows an error state when loading fails', async () => {
    vi.mocked(fetchAlerts).mockRejectedValue(new ApiError(500, 'boom'))
    renderAlerts('analyst')

    expect(await screen.findByRole('alert')).toHaveTextContent(/Could not load alerts/)
  })

  it('keeps acknowledge disabled for a viewer', async () => {
    vi.mocked(fetchAlerts).mockResolvedValue([alert])
    renderAlerts('viewer')

    const button = await screen.findByRole('button', { name: 'Acknowledge' })
    await waitFor(() => expect(button).toBeDisabled())
    expect(button).toHaveAttribute('title', 'Viewers cannot acknowledge alerts')
    expect(acknowledgeAlert).not.toHaveBeenCalled()
  })

  it('disables acknowledge when the alert VIP is outside the scoped VIP list', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchAlerts).mockResolvedValue([alert])
    vi.mocked(fetchVips).mockResolvedValue([
      {
        id: 'vip-2',
        name: 'Bala Krishnan',
        sensitivity: 'high',
        monitoring_active: true,
        config_version: 1,
        created_at: '2026-10-05T12:00:00Z',
      },
    ])
    renderAlerts('analyst')

    const button = await screen.findByRole('button', { name: 'Acknowledge' })
    await waitFor(() => expect(button).toBeDisabled())
    expect(button).toHaveAttribute('title', 'This alert is outside your VIP scope')
    await user.click(button)
    expect(acknowledgeAlert).not.toHaveBeenCalled()
  })

  it('clears an acknowledge error when a filter changes', async () => {
    const user = userEvent.setup()
    vi.mocked(fetchAlerts).mockResolvedValue([alert])
    vi.mocked(acknowledgeAlert).mockRejectedValue(new ApiError(404, 'alert not found'))
    renderAlerts('analyst')

    const button = await screen.findByRole('button', { name: 'Acknowledge' })
    await waitFor(() => expect(button).toBeEnabled())
    await user.click(button)

    expect(await screen.findByRole('alert')).toHaveTextContent('alert not found')

    await user.click(screen.getByLabelText('critical'))

    await waitFor(() => expect(screen.queryByRole('alert')).not.toBeInTheDocument())
  })
})
