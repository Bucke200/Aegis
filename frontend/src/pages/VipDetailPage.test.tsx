import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { fetchRules } from '../api/alerts'
import { fetchMe } from '../api/auth'
import { ApiError } from '../api/client'
import type { AlertRule, MeResponse, UserRole } from '../api/types'
import {
  addDomain,
  deleteDomain,
  fetchAliases,
  fetchContextKeywords,
  fetchDomains,
  fetchFingerprints,
  fetchOfficialAccounts,
  fetchReferenceMedia,
  fetchVip,
} from '../api/vips'
import { AuthProvider } from '../auth/AuthContext'
import { VipDetailPage } from './VipDetailPage'

vi.mock('../api/alerts', () => ({
  fetchRules: vi.fn(),
}))

vi.mock('../api/vips', () => ({
  fetchVip: vi.fn(),
  updateVip: vi.fn(),
  fetchDomains: vi.fn(),
  addDomain: vi.fn(),
  deleteDomain: vi.fn(),
  fetchAliases: vi.fn(),
  createAlias: vi.fn(),
  deleteAlias: vi.fn(),
  fetchContextKeywords: vi.fn(),
  createContextKeyword: vi.fn(),
  deleteContextKeyword: vi.fn(),
  fetchOfficialAccounts: vi.fn(),
  createOfficialAccount: vi.fn(),
  deleteOfficialAccount: vi.fn(),
  fetchReferenceMedia: vi.fn(),
  uploadReferenceMedia: vi.fn(),
  deleteReferenceMedia: vi.fn(),
  fetchFingerprints: vi.fn(),
  createFingerprint: vi.fn(),
  deleteFingerprint: vi.fn(),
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
  channels: ['slack'],
  quiet_hours: null,
  escalation_after: null,
  secondary_recipient: null,
  name: 'Seeded VIP rule',
  enabled: true,
  recipients: [],
  digest_severities: [],
  digest_interval: null,
  timezone: 'Asia/Kolkata',
  created_by: 'lead-1',
  created_at: '2026-10-05T12:00:00Z',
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

function renderVip(role: UserRole) {
  vi.mocked(fetchMe).mockResolvedValue(meFor(role))
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/vips/vip-1']}>
        <AuthProvider>
          <Routes>
            <Route path="/vips/:vipId" element={<VipDetailPage />} />
          </Routes>
        </AuthProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('VipDetailPage alert rules section', () => {
  beforeEach(() => {
    vi.mocked(fetchVip).mockResolvedValue({
      id: 'vip-1',
      name: 'Asha Verma',
      sensitivity: 'high',
      monitoring_active: true,
      config_version: 1,
      created_at: '2026-10-05T12:00:00Z',
    })
    vi.mocked(fetchDomains).mockResolvedValue([])
    vi.mocked(addDomain).mockReset()
    vi.mocked(deleteDomain).mockReset()
    vi.mocked(fetchAliases).mockResolvedValue([])
    vi.mocked(fetchContextKeywords).mockResolvedValue([])
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([])
    vi.mocked(fetchReferenceMedia).mockResolvedValue([])
    vi.mocked(fetchFingerprints).mockResolvedValue([])
    vi.mocked(fetchRules).mockResolvedValue([
      vipRule,
      { ...vipRule, id: 'rule-other', name: 'Other VIP rule', scope_id: 'vip-2' },
      { ...vipRule, id: 'rule-user', name: 'User rule', scope: 'user', scope_id: 'user-1' },
    ])
  })

  it('lists only this VIP rules with a link to edit', async () => {
    renderVip('analyst')

    const link = await screen.findByRole('link', { name: /Seeded VIP rule/ })
    expect(link).toHaveAttribute('href', '/alerts/rules?rule_id=rule-vip-1')
    expect(screen.queryByText(/Other VIP rule/)).not.toBeInTheDocument()
    expect(screen.queryByText(/User rule/)).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Add rule' })).not.toBeInTheDocument()
  })

  it('offers Add rule to leads', async () => {
    renderVip('lead')

    expect(await screen.findByRole('link', { name: /Seeded VIP rule/ })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Add rule' })).toHaveAttribute('href', '/alerts/rules?vip=vip-1')
  })
})

describe('VipDetailPage domains section', () => {
  beforeEach(() => {
    vi.mocked(fetchVip).mockResolvedValue({
      id: 'vip-1',
      name: 'Asha Verma',
      sensitivity: 'high',
      monitoring_active: true,
      config_version: 1,
      created_at: '2026-10-05T12:00:00Z',
    })
    vi.mocked(fetchDomains).mockResolvedValue([{ vip_id: 'vip-1', domain: 'example.test' }])
    vi.mocked(addDomain).mockReset()
    vi.mocked(deleteDomain).mockReset()
    vi.mocked(deleteDomain).mockResolvedValue(undefined)
    vi.mocked(fetchAliases).mockResolvedValue([])
    vi.mocked(fetchContextKeywords).mockResolvedValue([])
    vi.mocked(fetchOfficialAccounts).mockResolvedValue([])
    vi.mocked(fetchReferenceMedia).mockResolvedValue([])
    vi.mocked(fetchFingerprints).mockResolvedValue([])
    vi.mocked(fetchRules).mockResolvedValue([])
  })

  it('adds a trimmed domain without client-side canonicalisation', async () => {
    const user = userEvent.setup()
    vi.mocked(addDomain).mockResolvedValue({ vip_id: 'vip-1', domain: 'example.org' })
    renderVip('lead')

    const input = await screen.findByLabelText('Domain')
    await user.type(input, '  Example.ORG  ')
    const form = input.closest('form') as HTMLFormElement
    const submit = form.querySelector('button[type="submit"]') as HTMLButtonElement
    await user.click(submit)

    await waitFor(() => expect(addDomain).toHaveBeenCalledWith('vip-1', 'Example.ORG'))
  })

  it('deletes a domain through the mocked endpoint', async () => {
    const user = userEvent.setup()
    renderVip('lead')

    expect(await screen.findByText('example.test')).toBeInTheDocument()
    const removeButtons = screen.getAllByRole('button', { name: 'Remove' })
    await user.click(removeButtons[removeButtons.length - 1])

    await waitFor(() => expect(deleteDomain).toHaveBeenCalledWith('vip-1', 'example.test'))
  })

  it('renders the server 422 detail in an alert', async () => {
    const user = userEvent.setup()
    vi.mocked(addDomain).mockRejectedValue(new ApiError(422, 'body.domain: domain must not be empty'))
    renderVip('lead')

    const input = await screen.findByLabelText('Domain')
    await user.type(input, 'not a domain')
    const form = input.closest('form') as HTMLFormElement
    const submit = form.querySelector('button[type="submit"]') as HTMLButtonElement
    await user.click(submit)

    expect(await screen.findByRole('alert')).toHaveTextContent('body.domain: domain must not be empty')
  })

  it('hides domains from analysts and does not fetch them', async () => {
    renderVip('analyst')

    expect(await screen.findByText('Asha Verma')).toBeInTheDocument()
    expect(screen.queryByText('Domains')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Domain')).not.toBeInTheDocument()
    expect(fetchDomains).not.toHaveBeenCalled()
  })

  it('hides domains from viewers', async () => {
    renderVip('viewer')

    expect(await screen.findByText('Asha Verma')).toBeInTheDocument()
    expect(screen.queryByLabelText('Domain')).not.toBeInTheDocument()
    expect(fetchDomains).not.toHaveBeenCalled()
  })
})
