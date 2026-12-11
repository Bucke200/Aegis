import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

import type { Alert } from '../../api/types'
import { AlertCard } from './AlertCard'

const alert: Alert = {
  id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
  rule_id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
  incident_ids: ['cccccccc-cccc-cccc-cccc-cccccccccccc'],
  group_key: 'group-1',
  vip_id: 'dddddddd-dddd-dddd-dddd-dddddddddddd',
  user_id: null,
  severity: 'high',
  threat_type: 'violent_threat',
  kind: 'immediate',
  window_ends_at: '2026-10-05T12:30:00Z',
  created_at: '2026-10-05T12:00:00Z',
  acknowledged_at: null,
  acknowledged_by: null,
  escalated_at: null,
  digest_sent_at: null,
  deliveries: [
    {
      id: 'eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee',
      channel: 'email',
      status: 'sent',
      kind: 'initial',
      attempts: 1,
      sent_at: '2026-10-05T12:01:00Z',
    },
    {
      id: 'ffffffff-ffff-ffff-ffff-ffffffffffff',
      channel: 'slack',
      status: 'pending',
      kind: 'initial',
      attempts: 0,
      sent_at: null,
    },
  ],
}

describe('AlertCard', () => {
  it('renders all structured fields from the fixture', () => {
    render(
      <MemoryRouter>
        <AlertCard alert={alert} vipName="Asha Verma" canAcknowledge onAcknowledge={vi.fn()} />
      </MemoryRouter>,
    )

    expect(screen.getByTestId('severity-badge')).toHaveTextContent('high')
    expect(screen.getByText('immediate')).toBeInTheDocument()
    expect(screen.getByText('VIP: Asha Verma')).toBeInTheDocument()
    expect(screen.getByText('violent threat')).toBeInTheDocument()
    expect(screen.getByText('email: sent')).toBeInTheDocument()
    expect(screen.getByText('slack: pending')).toBeInTheDocument()
    expect(screen.getByText('Unacknowledged')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Open incident' })).toHaveAttribute(
      'href',
      `/incidents/${alert.incident_ids[0]}`,
    )
  })

  it('shows an em dash for VIP-less alerts', () => {
    render(
      <MemoryRouter>
        <AlertCard
          alert={{ ...alert, vip_id: null, user_id: 'user-1', kind: 'assignment' }}
          canAcknowledge
          onAcknowledge={vi.fn()}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('VIP: —')).toBeInTheDocument()
  })

  it('disables acknowledge for viewers with an explanatory title', async () => {
    const onAcknowledge = vi.fn()
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <AlertCard alert={alert} vipName="Asha Verma" canAcknowledge={false} onAcknowledge={onAcknowledge} />
      </MemoryRouter>,
    )

    const button = screen.getByRole('button', { name: 'Acknowledge' })
    expect(button).toBeDisabled()
    expect(button).toHaveAttribute('title', 'Viewers cannot acknowledge alerts')
    await user.click(button)
    expect(onAcknowledge).not.toHaveBeenCalled()
  })

  it('disables acknowledge for an out-of-scope alert with an explanatory title', async () => {
    const onAcknowledge = vi.fn()
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <AlertCard
          alert={alert}
          vipName="Asha Verma"
          canAcknowledge
          acknowledgeOutOfScope
          onAcknowledge={onAcknowledge}
        />
      </MemoryRouter>,
    )

    const button = screen.getByRole('button', { name: 'Acknowledge' })
    expect(button).toBeDisabled()
    expect(button).toHaveAttribute('title', 'This alert is outside your VIP scope')
    await user.click(button)
    expect(onAcknowledge).not.toHaveBeenCalled()
  })

  it('enables acknowledge for analysts and reports the alert id', async () => {
    const onAcknowledge = vi.fn()
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <AlertCard alert={alert} vipName="Asha Verma" canAcknowledge onAcknowledge={onAcknowledge} />
      </MemoryRouter>,
    )

    const button = screen.getByRole('button', { name: 'Acknowledge' })
    expect(button).toBeEnabled()
    await user.click(button)
    expect(onAcknowledge).toHaveBeenCalledWith(alert.id)
  })

  it('shows the acknowledgement time instead of the button once acknowledged', () => {
    render(
      <MemoryRouter>
        <AlertCard
          alert={{ ...alert, acknowledged_at: '2026-10-05T12:05:00Z', acknowledged_by: 'user-1' }}
          vipName="Asha Verma"
          canAcknowledge
          onAcknowledge={vi.fn()}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText(/Acknowledged/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
  })
})
