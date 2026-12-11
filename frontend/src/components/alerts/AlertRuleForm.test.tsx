import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'

import { ApiError } from '../../api/client'
import type { AlertRule, AlertRuleCreate, AlertRuleUpdate, UserRole, Vip } from '../../api/types'
import { AlertRuleForm } from './AlertRuleForm'

const vips: Vip[] = [
  {
    id: 'vip-1',
    name: 'Asha Verma',
    sensitivity: 'high',
    monitoring_active: true,
    config_version: 1,
    created_at: '2026-10-05T12:00:00Z',
  },
]

const vipRule: AlertRule = {
  id: 'rule-vip-1',
  scope: 'vip',
  scope_id: 'vip-1',
  min_severity: 'high',
  channels: ['email'],
  quiet_hours: { start: '22:00', end: '06:00' },
  escalation_after: 10,
  secondary_recipient: 'email:lead@example.test',
  name: 'VIP critical',
  enabled: true,
  recipients: [{ channel: 'email', address: 'team@example.test' }],
  digest_severities: ['low'],
  digest_interval: 'daily',
  timezone: 'Asia/Kolkata',
  created_by: 'lead-1',
  created_at: '2026-10-05T12:00:00Z',
}

interface Overrides {
  initialRule?: AlertRule | null
  role?: UserRole
  onCreate?: (input: AlertRuleCreate) => Promise<void>
  onUpdate?: (ruleId: string, input: AlertRuleUpdate) => Promise<void>
}

function renderForm(overrides: Overrides = {}) {
  const onCreate = overrides.onCreate ?? vi.fn(async () => undefined)
  const onUpdate = overrides.onUpdate ?? vi.fn(async () => undefined)
  render(
    <AlertRuleForm
      initialRule={overrides.initialRule ?? null}
      vips={vips}
      users={[]}
      currentUserId="user-1"
      role={overrides.role ?? 'lead'}
      onCreate={onCreate}
      onUpdate={onUpdate}
    />,
  )
  return { onCreate, onUpdate }
}

async function chooseVipScope(user: ReturnType<typeof userEvent.setup>) {
  await user.selectOptions(screen.getByLabelText('Scope'), 'vip')
  await user.selectOptions(screen.getByLabelText('VIP'), 'vip-1')
}

describe('AlertRuleForm', () => {
  it('blocks invalid quiet hours client-side', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderForm()
    await chooseVipScope(user)
    await user.click(screen.getByLabelText('Enable quiet hours'))
    await user.type(screen.getByLabelText('Quiet hours start'), '25:00')
    await user.type(screen.getByLabelText('Quiet hours end'), '06:00')
    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    expect(await screen.findByRole('alert')).toHaveTextContent('Quiet hours start and end must be HH:MM times')
    expect(onCreate).not.toHaveBeenCalled()
  })

  it('accepts quiet hours across midnight and sends digest fields', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderForm()
    await chooseVipScope(user)
    await user.click(screen.getByLabelText('Enable quiet hours'))
    await user.type(screen.getByLabelText('Quiet hours start'), '22:00')
    await user.type(screen.getByLabelText('Quiet hours end'), '06:00')
    await user.click(screen.getByLabelText('low'))
    await user.selectOptions(screen.getByLabelText('Digest interval'), 'daily')
    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    await waitFor(() => expect(onCreate).toHaveBeenCalledTimes(1))
    expect(vi.mocked(onCreate).mock.calls[0][0]).toMatchObject({
      scope: 'vip',
      scope_id: 'vip-1',
      quiet_hours: { start: '22:00', end: '06:00' },
      digest_severities: ['low'],
      digest_interval: 'daily',
      timezone: 'Asia/Kolkata',
    })
  })

  it('blocks a malformed secondary recipient', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderForm()
    await chooseVipScope(user)
    await user.type(screen.getByLabelText('Secondary recipient'), 'phone:12345')
    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'secondary_recipient must be email:<address> or slack:<id>',
    )
    expect(onCreate).not.toHaveBeenCalled()
  })

  it('hides recipients and secondary recipient for user-scope rules a viewer creates', async () => {
    const user = userEvent.setup()
    const { onCreate } = renderForm({ role: 'viewer' })

    expect(screen.getByText("User-scope rules use the owner's default recipients")).toBeInTheDocument()
    expect(screen.queryByLabelText('Secondary recipient')).not.toBeInTheDocument()
    expect(screen.queryByText('Recipients')).not.toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'vip' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    await waitFor(() => expect(onCreate).toHaveBeenCalledTimes(1))
    expect(vi.mocked(onCreate).mock.calls[0][0]).toMatchObject({
      scope: 'user',
      scope_id: 'user-1',
      recipients: [],
      secondary_recipient: null,
    })
  })

  it('prefills an existing rule and PATCHes only changed fields', async () => {
    const user = userEvent.setup()
    const { onUpdate } = renderForm({ initialRule: vipRule })

    expect(screen.getByLabelText('Name')).toHaveValue('VIP critical')
    expect(screen.getByLabelText('Minimum severity')).toHaveValue('high')
    expect(screen.getByLabelText('Timezone')).toHaveValue('Asia/Kolkata')
    expect(screen.getByLabelText('Quiet hours start')).toHaveValue('22:00')
    expect(screen.getByLabelText('Quiet hours end')).toHaveValue('06:00')
    expect(screen.getByLabelText('Recipient 1 address')).toHaveValue('team@example.test')
    expect(screen.getByLabelText('Secondary recipient')).toHaveValue('email:lead@example.test')

    await user.clear(screen.getByLabelText('Name'))
    await user.type(screen.getByLabelText('Name'), 'Renamed')
    await user.click(screen.getByRole('button', { name: 'Save rule' }))

    await waitFor(() => expect(onUpdate).toHaveBeenCalledTimes(1))
    expect(vi.mocked(onUpdate).mock.calls[0]).toEqual(['rule-vip-1', { name: 'Renamed' }])
  })

  it('surfaces a generic server detail verbatim', async () => {
    const user = userEvent.setup()
    const onCreate = vi.fn(async () => {
      throw new ApiError(422, 'unknown timezone \'Nowhere/Special\'')
    })
    renderForm({ onCreate })
    await chooseVipScope(user)
    await user.click(screen.getByRole('button', { name: 'Create rule' }))

    expect(await screen.findByRole('alert')).toHaveTextContent("unknown timezone 'Nowhere/Special'")
  })
})
